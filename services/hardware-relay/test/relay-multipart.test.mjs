import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { test } from "node:test";

import { JtiReplayGuard } from "../src/replay-guard.js";
import { claimsAt, createHarness, NOW_MS, NOW_S, sha256Hex } from "./support.mjs";

const MIB = 1024 * 1024;
const BASE = "https://relay.example.test/v1/candidates";
const ATTEMPT = "attempt-123456789-456-2";
const ARCHIVE_KEY = "candidates/123456789/456/2/candidate.tar";
const RECEIPT_KEY = "candidates/123456789/456/2/receipt.json";
const PART_SIZE = 5 * MIB;

function newHarness(options = {}) {
  const { completionDigest, ...harnessOptions } = options;
  let h;
  h = createHarness({
    ...harnessOptions,
    env: { MAX_ARCHIVE_BYTES: String(64 * MIB), ...options.env },
    deps: completionDigest ? {
      ...options.deps,
      digestStream: (stream) => h.completing
        ? completionDigest(stream)
        : new Response(stream).arrayBuffer().then((bytes) => sha256Hex(Buffer.from(bytes))),
    } : options.deps,
  });
  return h;
}

function material(total = 10 * MIB + 1024 * 1020) {
  assert.equal(total % 10240, 0);
  const archive = randomBytes(total);
  const parts = [];
  for (let offset = 0; offset < total; offset += PART_SIZE) {
    parts.push(archive.subarray(offset, Math.min(offset + PART_SIZE, total)));
  }
  return { archive, parts, sha256: sha256Hex(archive) };
}

function init(h, { sha256, total, partSize = PART_SIZE, claims, token } = {}) {
  return h.send({
    method: "POST",
    url: `${BASE}/multipart/init`,
    claims,
    token,
    digest: null,
    headers: { "content-type": "application/json" },
    body: Buffer.from(JSON.stringify({ archive_sha256: sha256, total_bytes: total, part_size: partSize })),
  });
}

function putPart(h, uploadId, partNumber, bytes, { sha256, claims, token, headers = {} } = {}) {
  return h.send({
    method: "PUT",
    url: `${BASE}/multipart/${uploadId}/parts/${partNumber}`,
    claims,
    token,
    digest: null,
    body: bytes,
    headers: { "x-part-sha256": sha256 ?? sha256Hex(bytes), ...headers },
  });
}

function complete(h, uploadId, { claims, token } = {}) {
  h.completing = true;
  return h.send({
    method: "POST",
    url: `${BASE}/multipart/${uploadId}/complete`,
    claims,
    token,
    digest: null,
    body: null,
  });
}

async function startUpload(h, data, overrides = {}) {
  const started = await init(h, { sha256: data.sha256, total: data.archive.length, ...overrides });
  assert.equal(started.status, 201, started.text);
  return started.json.upload_id;
}

test("only the configured feature workflow writes private envelopes for both upload modes", async () => {
  const workflow = ".github/workflows/feature-handoff.yml";
  const repository = "luminusOS/system-extensions";
  const identity = {
    repository, repository_id: "1474434141",
    workflow_ref: `${repository}/${workflow}@refs/heads/main`,
  };
  const env = { ALLOWED_REPOSITORY: repository, ALLOWED_REPOSITORY_ID: identity.repository_id };
  const legacy = newHarness({ env });
  assert.equal((await legacy.send({ claims: claimsAt(identity) })).status, 401);
  assert.equal(legacy.bucket.calls.length, 0);
  const h = newHarness({ env: { ...env, ALLOWED_WORKFLOW: workflow } });
  const data = material();
  const claims = () => claimsAt(identity);
  const id = await startUpload(h, data, { claims: claims() });
  for (const [index, bytes] of data.parts.entries()) {
    const part = await putPart(h, id, index + 1, bytes, { claims: claims() });
    assert.equal(part.status, 201, part.text);
  }
  const multipart = await complete(h, id, { claims: claims() });
  const single = await h.send({ claims: claimsAt({ ...identity, run_attempt: "3" }) });
  for (const [attempt, result] of [[2, multipart], [3, single]]) {
    assert.equal(result.status, 201, result.text);
    const prefix = `private-envelopes/v1/1474434141/456/${attempt}`;
    assert.equal(result.json.archive_key, `${prefix}/candidate.tar`);
    assert.equal(result.json.receipt_key, `${prefix}/receipt.json`);
    const receipt = JSON.parse(h.bucket.objects.get(result.json.receipt_key).bytes);
    assert.equal(receipt.workflow_ref, identity.workflow_ref);
    assert.equal(receipt.archive_key, result.json.archive_key);
    assert.equal(receipt.archive_sha256, sha256Hex(h.bucket.objects.get(receipt.archive_key).bytes));
  }
});

async function uploadAll(h, uploadId, data) {
  for (const [index, bytes] of data.parts.entries()) {
    const result = await putPart(h, uploadId, index + 1, bytes);
    assert.equal(result.status, 201, result.text);
  }
}

function lockState(h) {
  const { state } = h.replay.getGuard(ATTEMPT);
  const row = state.db.prepare("SELECT mode, state FROM attempt_locks").get();
  return { mode: row.mode, state: row.state };
}

function uploadPartCalls(h) {
  return h.bucket.calls.filter((call) => call.op === "uploadPart");
}

test("multipart initialization requires a GitHub OIDC bearer token", async () => {
  const h = newHarness();
  const result = await init(h, { sha256: "a".repeat(64), total: 10240, token: null });

  assert.equal(result.status, 401);
  assert.equal(result.json.error.code, "invalid_token");
  assert.equal(h.bucket.objects.size, 0);
  assert.equal(h.bucket.uploads.size, 0);
});

test("multipart init rejects unaligned archive size before any R2 or attempt reservation", async () => {
  const h = newHarness();
  const result = await init(h, { sha256: "a".repeat(64), total: 10241 });
  assert.equal(result.status, 400);
  assert.equal(result.json.error.code, "invalid_multipart_init");
  assert.equal(h.bucket.calls.length, 0);
  assert.equal(h.bucket.uploads.size, 0);
  assert.equal(h.replay.names.some((name) => name.startsWith("attempt-")), false);
});

test("three-part upload assembles the archive and writes the receipt last", async () => {
  const h = newHarness();
  const data = material();
  assert.equal(data.parts.length, 3);
  assert.ok(data.parts[2].length < PART_SIZE);

  const started = await init(h, { sha256: data.sha256, total: data.archive.length });
  assert.equal(started.status, 201);
  assert.deepEqual(Object.keys(started.json).sort(), ["max_part_bytes", "part_count", "part_size", "upload_id"]);
  assert.equal(started.json.part_count, 3);
  assert.equal(started.json.part_size, PART_SIZE);
  assert.equal(started.json.max_part_bytes, 50 * MIB);
  assert.equal(h.bucket.objects.size, 0);
  assert.equal(h.bucket.calls.filter((call) => call.op === "createMultipartUpload").length, 1);

  const uploadId = started.json.upload_id;
  await uploadAll(h, uploadId, data);
  assert.equal(h.bucket.objects.size, 0);

  const done = await complete(h, uploadId);
  assert.equal(done.status, 201, done.text);
  assert.deepEqual(done.json, {
    archive_key: ARCHIVE_KEY,
    receipt_key: RECEIPT_KEY,
    archive_sha256: data.sha256,
    archive_size: data.archive.length,
  });

  const archive = h.bucket.objects.get(ARCHIVE_KEY);
  assert.ok(archive.bytes.equals(data.archive));
  assert.equal(archive.customMetadata.archive_sha256, data.sha256);
  assert.equal(archive.customMetadata.run_attempt, "2");
  assert.equal(archive.httpMetadata.contentType, "application/x-tar");
  const receipt = JSON.parse(h.bucket.objects.get(RECEIPT_KEY).bytes.toString());
  assert.equal(receipt.schema, 1);
  assert.equal(receipt.archive_key, ARCHIVE_KEY);
  assert.equal(receipt.archive_sha256, data.sha256);
  assert.equal(receipt.archive_size, data.archive.length);
  assert.equal(receipt.repository_id, "123456789");
  assert.equal(receipt.run_attempt, "2");

  const receiptPuts = h.bucket.calls.filter((call) => call.op === "put");
  assert.equal(receiptPuts.length, 1);
  assert.equal(receiptPuts[0].key, RECEIPT_KEY);
  assert.deepEqual(receiptPuts[0].options.onlyIf, { etagDoesNotMatch: "*" });
  const order = h.bucket.calls.map((call) => call.op);
  assert.ok(order.lastIndexOf("complete") < order.lastIndexOf("head"));
  assert.ok(order.lastIndexOf("head") < order.indexOf("put"));
  assert.equal(order.includes("get"), false);
  assert.equal(h.bucket.uploads.size, 0);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "committed" });
  assert.equal(h.replay.consumedCount(), 5);
});

test("a single-part upload smaller than the minimum part size completes", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 201);
  assert.equal((await complete(h, uploadId)).status, 201);
  assert.ok(h.bucket.objects.get(ARCHIVE_KEY).bytes.equals(data.archive));
});

test("completion checks metadata without reading the archive", async () => {
  const h = newHarness();
  h.bucket.get = async () => { throw new Error("unexpected read"); };
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await uploadAll(h, uploadId, data);
  assert.equal((await complete(h, uploadId)).status, 201);
});

test("completion rejects incorrect or unsafe R2 sizes before digesting", async () => {
  for (const size of [0, 10241, undefined, Number.MAX_SAFE_INTEGER + 1]) {
    let digests = 0;
    const h = newHarness({ completionDigest: async () => { digests++; return ""; } });
    const data = material(10240);
    const uploadId = await startUpload(h, data);
    await uploadAll(h, uploadId, data);
    const head = h.bucket.head;
    h.bucket.head = async (key) => ({ ...await head(key), size });
    const result = await complete(h, uploadId);
    assert.equal(result.status, 400);
    assert.equal(result.json.error.code, "digest_mismatch");
    assert.equal(digests, 0);
    assert.equal(h.bucket.objects.size, 0);
    assert.deepEqual(lockState(h), { mode: "multipart", state: "aborted" });
  }
});

test("an absent archive after complete aborts the session", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await uploadAll(h, uploadId, data);
  h.bucket.head = async () => null;
  const result = await complete(h, uploadId);
  assert.equal(result.status, 502);
  assert.equal(result.json.error.code, "storage_unavailable");
  assert.deepEqual(lockState(h), { mode: "multipart", state: "aborted" });
});

test("a failed rollback after a head failure keeps the session locked", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await uploadAll(h, uploadId, data);
  h.bucket.failNext("head", ARCHIVE_KEY);
  h.bucket.failNext("delete", ARCHIVE_KEY);

  const result = await complete(h, uploadId);
  assert.equal(result.status, 502);
  assert.equal(result.json.error.code, "storage_unavailable");
  assert.equal(h.bucket.objects.has(ARCHIVE_KEY), true);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "completing" });
  assert.ok(h.logs.some((entry) => entry.event === "archive_rollback_failed"));
  assert.equal((await init(h, { sha256: data.sha256, total: data.archive.length })).status, 409);
});

test("a failed head rolls back the archive and aborts the session", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await uploadAll(h, uploadId, data);
  h.bucket.failNext("head", ARCHIVE_KEY);

  const result = await complete(h, uploadId);
  assert.equal(result.status, 502);
  assert.equal(result.json.error.code, "storage_unavailable");
  assert.equal(h.bucket.objects.size, 0);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "aborted" });
});

test("a single PUT blocks multipart initialization for the same attempt", async () => {
  const h = newHarness();
  const body = Buffer.alloc(10240, 3);
  assert.equal((await h.send({ body })).status, 201);
  h.bucket.calls.length = 0;

  const data = material(10240);
  const result = await init(h, { sha256: data.sha256, total: data.archive.length });
  assert.equal(result.status, 409);
  assert.equal(result.json.error.code, "object_exists");
  assert.equal(h.bucket.calls.some((call) => call.op === "createMultipartUpload"), false);
});

test("an uncommitted single-PUT lock blocks multipart even when R2 shows no object", async () => {
  const h = newHarness();
  const identity = { repositoryId: "123456789", runId: "456", runAttempt: "2",
    sha: "a".repeat(40), workflowRef: "x" };
  h.replay.getGuard(ATTEMPT).guard.beginSingleAttempt({
    identity, archiveKey: ARCHIVE_KEY, receiptKey: RECEIPT_KEY,
  });

  const data = material(10240);
  const result = await init(h, { sha256: data.sha256, total: data.archive.length });
  assert.equal(result.status, 409);
  assert.equal(result.json.error.code, "object_exists");
  assert.equal(h.bucket.aborted.length, 1);
  assert.equal(h.bucket.uploads.size, 0);

  const single = await h.send({ body: Buffer.alloc(10240, 1) });
  assert.equal(single.status, 409);
  assert.equal(h.bucket.objects.size, 0);
});

test("an open multipart session blocks a single PUT and a committed one keeps blocking", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);

  const blocked = await h.send({ body: Buffer.alloc(10240, 1) });
  assert.equal(blocked.status, 409);
  assert.equal(blocked.json.error.code, "object_exists");
  assert.equal(h.bucket.calls.some((call) => call.op === "put" && call.key === ARCHIVE_KEY), false);

  assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 201);
  assert.equal((await complete(h, uploadId)).status, 201);
  const after = await h.send({ body: Buffer.alloc(10240, 1) });
  assert.equal(after.status, 409);
  assert.ok(h.bucket.objects.get(ARCHIVE_KEY).bytes.equals(data.archive));
});

test("an ambiguous single-PUT storage failure keeps the attempt locked against multipart", async () => {
  const h = newHarness();
  h.bucket.failNextPut("candidate.tar");
  const failed = await h.send({ body: Buffer.alloc(10240, 1) });
  assert.equal(failed.status, 503);
  assert.equal(h.bucket.objects.size, 0);
  assert.deepEqual(lockState(h), { mode: "single", state: "active" });

  const data = material(10240);
  const result = await init(h, { sha256: data.sha256, total: data.archive.length });
  assert.equal(result.status, 409);
});

test("a single PUT rejected for a bad digest frees the attempt", async () => {
  const h = newHarness();
  const bad = await h.send({ body: Buffer.alloc(10240, 1), digest: "0".repeat(64) });
  assert.equal(bad.status, 400);
  assert.deepEqual(lockState(h), { mode: "single", state: "aborted" });

  const data = material(10240);
  const result = await init(h, { sha256: data.sha256, total: data.archive.length });
  assert.equal(result.status, 201);
});

test("concurrent multipart initializations admit exactly one and abort the other upload", async () => {
  const h = newHarness();
  const data = material(10240);
  const results = await Promise.all([
    init(h, { sha256: data.sha256, total: data.archive.length }),
    init(h, { sha256: data.sha256, total: data.archive.length }),
  ]);
  assert.deepEqual(results.map((result) => result.status).sort(), [201, 409]);
  assert.equal(results.find((result) => result.status === 409).json.error.code, "object_exists");
  assert.equal(h.bucket.aborted.length, 1);
  assert.equal(h.bucket.uploads.size, 1);
  const winner = results.find((result) => result.status === 201).json.upload_id;
  assert.deepEqual([...h.bucket.uploads.keys()], [winner]);
});

test("initialization refuses an occupied archive or receipt key", async () => {
  for (const key of [ARCHIVE_KEY, RECEIPT_KEY]) {
    const h = newHarness();
    h.bucket.objects.set(key, { key, bytes: Buffer.from("x"), size: 1 });
    const data = material(10240);
    const result = await init(h, { sha256: data.sha256, total: data.archive.length });
    assert.equal(result.status, 409);
    assert.equal(h.bucket.calls.some((call) => call.op === "createMultipartUpload"), false);
  }
});

test("initialization validates its body before spending the token", async () => {
  const h = newHarness();
  const result = await h.send({
    method: "POST",
    url: `${BASE}/multipart/init`,
    digest: null,
    body: Buffer.from(JSON.stringify({ archive_sha256: "A".repeat(64), total_bytes: 10240, part_size: PART_SIZE })),
  });
  assert.equal(result.status, 400);
  assert.equal(result.json.error.code, "invalid_multipart_init");
  assert.equal(h.replay.consumedCount(), 0);
  assert.equal(h.bucket.uploads.size, 0);

  const oversized = await h.send({
    method: "POST",
    url: `${BASE}/multipart/init`,
    digest: null,
    body: Buffer.alloc(2048, 0x20),
  });
  assert.equal(oversized.status, 400);
  assert.equal(h.replay.consumedCount(), 0);
});

test("concurrent and duplicate parts are refused before R2 is touched", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);

  const hold = h.bucket.holdNextUploadPart();
  const first = putPart(h, uploadId, 1, data.archive);
  await hold.started;
  const second = await putPart(h, uploadId, 1, data.archive);
  assert.equal(second.status, 409);
  assert.equal(second.json.error.code, "part_exists");
  assert.equal(uploadPartCalls(h).length, 1);

  hold.release();
  assert.equal((await first).status, 201);
  const third = await putPart(h, uploadId, 1, data.archive);
  assert.equal(third.status, 409);
  assert.equal(uploadPartCalls(h).length, 1);
});

test("part numbers outside 1..part_count are refused", async () => {
  const h = newHarness();
  const data = material();
  const uploadId = await startUpload(h, data);
  for (const partNumber of [4, 1000]) {
    const result = await putPart(h, uploadId, partNumber, data.parts[0]);
    assert.equal(result.status, 400, String(partNumber));
    assert.equal(result.json.error.code, "invalid_part_number");
  }
  for (const partNumber of ["0", "01", "-1", "x"]) {
    const result = await putPart(h, uploadId, partNumber, data.parts[0]);
    assert.equal(result.status, 404, partNumber);
  }
  assert.equal(uploadPartCalls(h).length, 0);
});

test("part sizes must match the plan exactly and never exceed the part limit", async () => {
  const h = newHarness({ env: { MAX_PART_BYTES: String(PART_SIZE) } });
  const data = material();
  const uploadId = await startUpload(h, data);

  const short = await putPart(h, uploadId, 1, data.parts[0].subarray(0, PART_SIZE - 1));
  assert.equal(short.status, 400);
  assert.equal(short.json.error.code, "length_mismatch");
  const lastTooBig = await putPart(h, uploadId, 3, data.parts[0]);
  assert.equal(lastTooBig.status, 400);
  const tooBig = await putPart(h, uploadId, 1, Buffer.alloc(PART_SIZE + 1));
  assert.equal(tooBig.status, 413);
  assert.equal(tooBig.json.error.code, "payload_too_large");
  assert.equal(uploadPartCalls(h).length, 0);

  const ok = await putPart(h, uploadId, 1, data.parts[0]);
  assert.equal(ok.status, 201);
});

test("X-Part-Sha256 is required, well formed and checked against the body", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const consumed = h.replay.consumedCount();

  const missing = await h.send({
    method: "PUT", url: `${BASE}/multipart/${uploadId}/parts/1`, digest: null, body: data.archive,
  });
  assert.equal(missing.status, 400);
  assert.equal(missing.json.error.code, "invalid_digest_header");
  const malformed = await putPart(h, uploadId, 1, data.archive, { sha256: "F".repeat(64) });
  assert.equal(malformed.status, 400);
  assert.equal(h.replay.consumedCount(), consumed);

  const wrong = await putPart(h, uploadId, 1, data.archive, { sha256: "0".repeat(64) });
  assert.equal(wrong.status, 400);
  assert.equal(wrong.json.error.code, "digest_mismatch");

  const retry = await putPart(h, uploadId, 1, data.archive);
  assert.equal(retry.status, 201);
  assert.equal((await complete(h, uploadId)).status, 201);
});

test("a clean R2 failure while uploading a part releases the reservation", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  h.bucket.failNext("uploadPart", "candidate.tar", new Error("secret-internal-detail"));
  const failed = await putPart(h, uploadId, 1, data.archive);
  assert.equal(failed.status, 503);
  assert.ok(!failed.text.includes("secret-internal-detail"));
  assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 201);
});

test("R2 cancellation with TypeError is a storage failure", { timeout: 3000 }, async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  h.bucket.failNext("uploadPart", "candidate.tar", new TypeError("R2 failed"));
  const result = await putPart(h, uploadId, 1, data.archive);
  assert.equal(result.status, 503, result.text);
  assert.equal(result.json.error.code, "storage_unavailable");
  assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 201);
});

test("R2 reader cancellation with TypeError is a storage failure", { timeout: 3000 }, async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const resume = h.bucket.resumeMultipartUpload.bind(h.bucket);
  h.bucket.resumeMultipartUpload = (...args) => {
    const upload = resume(...args);
    upload.uploadPart = async (_part, body) => {
      const reader = body.getReader();
      const error = new TypeError("R2 failed");
      await reader.cancel(error);
      throw error;
    };
    return upload;
  };
  const result = await putPart(h, uploadId, 1, data.archive);
  assert.equal(result.status, 503, result.text);
  assert.equal(result.json.error.code, "storage_unavailable");
});

test("R2 failure aborts hashing an unfinished input stream", { timeout: 3000 }, async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  let cancelled = false;
  const body = new ReadableStream({
    pull() { return new Promise(() => {}); },
    cancel() { cancelled = true; },
  });
  h.bucket.failNext("uploadPart", "candidate.tar", new TypeError("R2 failed"));
  const result = await h.send({
    method: "PUT",
    url: `${BASE}/multipart/${uploadId}/parts/1`,
    body,
    digest: null,
    headers: { "content-length": "10240", "x-part-sha256": data.sha256 },
  });
  assert.equal(result.status, 503, result.text);
  assert.equal(result.json.error.code, "storage_unavailable");
  assert.equal(cancelled, true);
});

test("R2 awaiting reader cancellation releases an infinite part upload", { timeout: 3000 }, async () => {
  const h = newHarness({ deps: {
    digestStream: async (stream, { signal }) => {
      const chunks = [];
      await stream.pipeTo(new WritableStream({ write(chunk) { chunks.push(chunk); } }), { signal });
      return sha256Hex(Buffer.concat(chunks));
    },
  } });
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const resume = h.bucket.resumeMultipartUpload.bind(h.bucket);
  let inputCancelled;
  const cancellation = new Promise((resolve) => { inputCancelled = resolve; });
  let fail = true;
  h.bucket.resumeMultipartUpload = (...args) => {
    const upload = resume(...args);
    if (fail) {
      fail = false;
      upload.uploadPart = async (_part, body) => {
        const reader = body.getReader();
        const error = new TypeError("r2 abort");
        await reader.cancel(error);
        await cancellation;
        throw error;
      };
    }
    return upload;
  };
  const body = new ReadableStream({
    pull() { return new Promise(() => {}); },
    cancel() { inputCancelled(); },
  });
  const result = await h.send({
    method: "PUT", url: `${BASE}/multipart/${uploadId}/parts/1`, body, digest: null,
    headers: { "content-length": "10240", "x-part-sha256": data.sha256 },
  });
  assert.equal(result.status, 503, result.text);
  assert.equal(result.json.error.code, "storage_unavailable");
  assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 201);
});

test("digest failure releases an infinite part upload", { timeout: 3000 }, async () => {
  let fail = true;
  const h = newHarness({ deps: {
    digestStream: async (stream) => {
      if (fail) {
        fail = false;
        throw new Error("digest failed");
      }
      return sha256Hex(Buffer.from(await new Response(stream).arrayBuffer()));
    },
  } });
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const body = new ReadableStream({ pull() { return new Promise(() => {}); } });
  const result = await h.send({
    method: "PUT", url: `${BASE}/multipart/${uploadId}/parts/1`, body, digest: null,
    headers: { "content-length": "10240", "x-part-sha256": data.sha256 },
  });
  assert.equal(result.status, 503, result.text);
  assert.equal(result.json.error.code, "storage_unavailable");
  assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 201);
});

test("part upload hashes the native tee branch without createDigest", async () => {
  let digests = 0;
  const h = newHarness({ deps: {
    createDigest: () => { throw new Error("unexpected createDigest"); },
    digestStream: async (stream) => {
      digests++;
      return sha256Hex(Buffer.from(await new Response(stream).arrayBuffer()));
    },
  } });
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const result = await putPart(h, uploadId, 1, data.archive);
  assert.equal(result.status, 201);
  assert.equal(result.json.part_sha256, data.sha256);
  assert.equal(digests, 1);
});

for (const adjustment of [-1, 1]) {
  test(`part body ${adjustment < 0 ? "shorter" : "longer"} than declared releases reservation`, async () => {
    const h = newHarness();
    const data = material(10240);
    const uploadId = await startUpload(h, data);
    const body = Buffer.alloc(data.archive.length + adjustment);
    const result = await putPart(h, uploadId, 1, body, {
      headers: { "content-length": String(data.archive.length) },
    });
    assert.equal(result.status, 400, result.text);
    assert.equal(result.json.error.code, "length_mismatch");
    assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 201);
  });
}

test("early R2 TypeError without reading releases reservation without hanging", { timeout: 3000 }, async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const resume = h.bucket.resumeMultipartUpload.bind(h.bucket);
  let fail = true;
  h.bucket.resumeMultipartUpload = (...args) => {
    const upload = resume(...args);
    if (fail) {
      fail = false;
      upload.uploadPart = async () => { throw new TypeError("r2 network error"); };
    }
    return upload;
  };
  const result = await putPart(h, uploadId, 1, data.archive);
  assert.equal(result.status, 503, result.text);
  assert.equal(result.json.error.code, "storage_unavailable");
  assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 201);
});

test("complete refuses a missing part and the session stays usable", async () => {
  const h = newHarness();
  const data = material();
  const uploadId = await startUpload(h, data);
  for (const index of [0, 2]) {
    assert.equal((await putPart(h, uploadId, index + 1, data.parts[index])).status, 201);
  }
  const incomplete = await complete(h, uploadId);
  assert.equal(incomplete.status, 409);
  assert.equal(incomplete.json.error.code, "parts_missing");
  assert.equal(h.bucket.calls.some((call) => call.op === "complete"), false);
  assert.equal(h.bucket.objects.size, 0);

  assert.equal((await putPart(h, uploadId, 2, data.parts[1])).status, 201);
  assert.equal((await complete(h, uploadId)).status, 201);
});

test("a reserved but unfinished part blocks completion", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const hold = h.bucket.holdNextUploadPart();
  const pending = putPart(h, uploadId, 1, data.archive);
  await hold.started;
  const early = await complete(h, uploadId);
  assert.equal(early.status, 409);
  hold.release();
  await pending;
  assert.equal((await complete(h, uploadId)).status, 201);
});

test("a completed upload cannot be completed or extended again", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  assert.equal((await complete(h, uploadId)).status, 201);
  assert.equal((await complete(h, uploadId)).status, 404);
  assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 404);
  assert.equal(h.bucket.calls.filter((call) => call.op === "complete").length, 1);
});

test("the claimed linear digest is recorded for downstream verification", async () => {
  const h = newHarness();
  const data = material();
  const uploadId = await startUpload(h, data, { sha256: "0".repeat(64) });
  await uploadAll(h, uploadId, data);

  const result = await complete(h, uploadId);
  assert.equal(result.status, 201);
  assert.equal(result.json.archive_sha256, "0".repeat(64));
  assert.equal(JSON.parse(h.bucket.objects.get(RECEIPT_KEY).bytes).archive_sha256, "0".repeat(64));
});

test("same-size R2 corruption remains for downstream digest verification", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  h.bucket.corruptNextComplete();

  const result = await complete(h, uploadId);
  assert.equal(result.status, 201);
  assert.notEqual(sha256Hex(h.bucket.objects.get(ARCHIVE_KEY).bytes), result.json.archive_sha256);
});

test("a failed rollback after a digest mismatch keeps the attempt locked", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data, { sha256: "0".repeat(64) });
  await putPart(h, uploadId, 1, data.archive);
  const head = h.bucket.head;
  h.bucket.head = async (key) => ({ ...await head(key), size: 1 });
  h.bucket.failNext("delete", ARCHIVE_KEY, new Error("delete failed"));

  const result = await complete(h, uploadId);
  assert.equal(result.status, 400);
  assert.equal(h.bucket.objects.has(ARCHIVE_KEY), true);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "completing" });
  assert.ok(h.logs.some((entry) => entry.event === "archive_rollback_failed"));
  const retry = await init(h, { sha256: data.sha256, total: data.archive.length });
  assert.equal(retry.status, 409);
});

test("a failed complete with no object aborts the upload and frees the attempt", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  h.bucket.failNext("complete", ARCHIVE_KEY);

  const result = await complete(h, uploadId);
  assert.equal(result.status, 502);
  assert.deepEqual(h.bucket.aborted, [uploadId]);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "aborted" });
});

test("failed complete and abort keeps attempt locked until alarm successfully retries abort", async () => {
  let now = NOW_MS;
  const h = newHarness({ deps: { now: () => now } });
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  h.bucket.failNext("complete", ARCHIVE_KEY);
  h.bucket.failNext("abort", ARCHIVE_KEY);
  const result = await complete(h, uploadId);
  assert.equal(result.status, 502);
  assert.equal(lockState(h).state, "completing");
  assert.equal((await init(h, { sha256: data.sha256, total: data.archive.length })).status, 409);
  const { guard, state } = h.replay.getGuard(ATTEMPT);
  assert.equal(state.db.prepare("SELECT COUNT(*) AS n FROM multipart_abort_pending").get().n, 1);
  const firstDeadline = await state.storage.getAlarm();
  assert.ok(firstDeadline > now && firstDeadline < now + 6 * 3600 * 1000);
  assert.equal(h.bucket.calls.filter((call) => call.op === "abort" && call.uploadId === uploadId).length, 1);
  now = firstDeadline;
  h.bucket.failNext("abort", ARCHIVE_KEY);
  await guard.alarm();
  assert.equal(lockState(h).state, "completing");
  assert.equal(h.bucket.calls.filter((call) => call.op === "abort" && call.uploadId === uploadId).length, 2);
  const retryDeadline = await state.storage.getAlarm();
  assert.ok(retryDeadline > now);
  now = retryDeadline;
  const restarted = new JtiReplayGuard(state, { RELAY_BUCKET: h.bucket });
  restarted.currentTimeSeconds = () => Math.floor(now / 1000);
  await restarted.alarm();
  assert.equal(h.bucket.calls.filter((call) => call.op === "abort" && call.uploadId === uploadId).length, 3);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "aborted" });
  assert.equal(state.db.prepare("SELECT COUNT(*) AS n FROM multipart_abort_pending").get().n, 0);
  assert.equal(state.db.prepare("SELECT COUNT(*) AS n FROM multipart_parts").get().n, 0);
  const fresh = await init(h, {
    sha256: data.sha256, total: data.archive.length, claims: claimsAt({}, Math.floor(now / 1000)),
  });
  assert.equal(fresh.status, 201);
});

test("a failed complete whose state cannot be determined stays locked", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  h.bucket.failNext("complete", ARCHIVE_KEY);
  h.bucket.failNext("head", ARCHIVE_KEY);

  const result = await complete(h, uploadId);
  assert.equal(result.status, 502);
  assert.deepEqual(h.bucket.aborted, []);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "completing" });
});

test("a complete whose response was lost reconciles through the read-back", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  const handle = h.bucket.resumeMultipartUpload.bind(h.bucket);
  h.bucket.resumeMultipartUpload = (key, id) => {
    const upload = handle(key, id);
    const original = upload.complete.bind(upload);
    upload.complete = async (parts) => {
      await original(parts);
      throw new Error("lost response");
    };
    return upload;
  };

  const result = await complete(h, uploadId);
  assert.equal(result.status, 201);
  assert.ok(h.bucket.objects.has(RECEIPT_KEY));
  assert.deepEqual(lockState(h), { mode: "multipart", state: "committed" });
});

test("a receipt put that failed with no receipt present rolls back and frees the attempt", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  h.bucket.failNextPut("receipt.json");

  const result = await complete(h, uploadId);
  assert.equal(result.status, 502);
  assert.equal(h.bucket.objects.size, 0);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "aborted" });
});

test("an ambiguous receipt put that actually committed reconciles and keeps both objects", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  const put = h.bucket.put.bind(h.bucket);
  h.bucket.put = async (key, value, options) => {
    const result = await put(key, value, options);
    if (key === RECEIPT_KEY) throw new Error("lost response");
    return result;
  };

  const result = await complete(h, uploadId);
  assert.equal(result.status, 201);
  assert.equal(h.bucket.objects.size, 2);
  assert.equal(h.bucket.calls.some((call) => call.op === "delete"), false);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "committed" });
});

test("a foreign receipt found after a failed put preserves the archive and stays locked", async () => {
  for (const foreign of ['{"jti":"other"}', "invalid json"]) {
    const h = newHarness();
    const data = material(10240);
    const uploadId = await startUpload(h, data);
    await putPart(h, uploadId, 1, data.archive);
    h.bucket.failNextPut("receipt.json");
    const get = h.bucket.get.bind(h.bucket);
    h.bucket.get = async (key) =>
      key === RECEIPT_KEY ? { size: foreign.length, text: async () => foreign } : get(key);

    const result = await complete(h, uploadId);
    assert.equal(result.status, 409);
    assert.equal(result.json.error.code, "receipt_conflict");
    assert.equal(h.bucket.objects.has(ARCHIVE_KEY), true);
    assert.equal(h.bucket.calls.some((call) => call.op === "delete"), false);
    assert.deepEqual(lockState(h), { mode: "multipart", state: "completing" });
  }
});

test("a failed receipt reconciliation read preserves the archive", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  h.bucket.failNextPut("receipt.json");
  const get = h.bucket.get.bind(h.bucket);
  h.bucket.get = async (key) => {
    if (key === RECEIPT_KEY) throw new Error("read failure");
    return get(key);
  };

  const result = await complete(h, uploadId);
  assert.equal(result.status, 500);
  assert.equal(result.json.error.code, "receipt_reconciliation_failed");
  assert.equal(h.bucket.objects.has(ARCHIVE_KEY), true);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "completing" });
});

test("tokens from another run attempt or commit cannot touch the session", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);

  for (const overrides of [{ run_attempt: "3" }, { sha: "d".repeat(40) }]) {
    const part = await putPart(h, uploadId, 1, data.archive, { claims: claimsAt(overrides) });
    assert.equal(part.status, 404, JSON.stringify(overrides));
    assert.equal(part.json.error.code, "upload_not_found");
    const done = await complete(h, uploadId, { claims: claimsAt(overrides) });
    assert.equal(done.status, 404, JSON.stringify(overrides));
  }
  assert.equal(uploadPartCalls(h).length, 0);
  assert.equal(h.bucket.calls.some((call) => call.op === "complete"), false);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "active" });

  const missing = await putPart(h, uploadId, 1, data.archive, { token: null });
  assert.equal(missing.status, 401);
  assert.equal((await putPart(h, uploadId, 1, data.archive)).status, 201);
});

test("every multipart request spends its token and a replay is refused", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const token = h.issuer.mint(claimsAt());
  assert.equal((await putPart(h, uploadId, 1, data.archive, { token })).status, 201);
  const replay = await complete(h, uploadId, { token });
  assert.equal(replay.status, 409);
  assert.equal(replay.json.error.code, "token_replayed");
  assert.equal(h.bucket.calls.some((call) => call.op === "complete"), false);
});

test("multipart routes accept only their own method and exact path", async () => {
  const h = newHarness();
  const cases = [
    [`${BASE}/multipart/init`, "POST", ["GET", "PUT", "DELETE"]],
    [`${BASE}/multipart/abc/parts/1`, "PUT", ["GET", "POST", "DELETE"]],
    [`${BASE}/multipart/abc/complete`, "POST", ["GET", "PUT", "DELETE"]],
  ];
  for (const [url, allow, methods] of cases) {
    for (const method of methods) {
      const result = await h.send({ method, url, body: null, digest: null });
      assert.equal(result.status, 405, `${method} ${url}`);
      assert.equal(result.response.headers.get("allow"), allow);
    }
  }
  for (const url of [
    `${BASE}/multipart`,
    `${BASE}/multipart/init/`,
    `${BASE}/multipart/init?x=1`,
    `${BASE}/multipart/a%2Fb/complete`,
    `${BASE}/multipart/abc/parts`,
    `${BASE}/multipart/abc/parts/1/extra`,
  ]) {
    const result = await h.send({ method: "POST", url, body: null, digest: null });
    assert.equal(result.status, 404, url);
  }
  assert.equal(h.bucket.calls.length, 0);
});

test("an abandoned session is aborted by the alarm and then rejects parts", async () => {
  let now = NOW_MS;
  const h = newHarness({ deps: { now: () => now } });
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const { guard, state } = h.replay.getGuard(ATTEMPT);
  const deadline = Math.max(...state.alarmHistory);
  assert.ok(deadline > (NOW_S + 3600) * 1000);

  await guard.alarm();
  assert.deepEqual(h.bucket.aborted, []);
  assert.equal(lockState(h).state, "active");

  now = deadline + 1000;
  await guard.alarm();
  assert.deepEqual(h.bucket.aborted, [uploadId]);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "aborted" });

  const late = await putPart(h, uploadId, 1, data.archive, { claims: claimsAt({}, Math.floor(now / 1000)) });
  assert.equal(late.status, 404);
  const fresh = await init(h, {
    sha256: data.sha256,
    total: data.archive.length,
    claims: claimsAt({}, Math.floor(now / 1000)),
  });
  assert.equal(fresh.status, 201);
});

test("the alarm never aborts a committed session", async () => {
  let now = NOW_MS;
  const h = newHarness({ deps: { now: () => now } });
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  await putPart(h, uploadId, 1, data.archive);
  assert.equal((await complete(h, uploadId)).status, 201);

  now += 7 * 3600 * 1000;
  await h.replay.getGuard(ATTEMPT).guard.alarm();
  assert.deepEqual(h.bucket.aborted, []);
  assert.deepEqual(lockState(h), { mode: "multipart", state: "committed" });
  assert.equal(h.bucket.objects.size, 2);
});

test("an unavailable attempt guard fails multipart requests closed", async () => {
  const h = newHarness();
  const data = material(10240);
  const uploadId = await startUpload(h, data);
  const names = h.replay.getByName.bind(h.replay);
  h.replay.getByName = (name) => {
    const stub = names(name);
    if (!name.startsWith("attempt-")) return stub;
    return new Proxy(stub, {
      get: () => async () => {
        throw new Error("guard down");
      },
    });
  };
  const part = await putPart(h, uploadId, 1, data.archive);
  assert.equal(part.status, 503);
  assert.equal(uploadPartCalls(h).length, 0);
  const done = await complete(h, uploadId);
  assert.equal(done.status, 503);
  assert.equal(h.bucket.calls.some((call) => call.op === "complete"), false);
});
