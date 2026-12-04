import assert from "node:assert/strict";
import { test } from "node:test";

import {
  NOW_S,
  RECORD,
  archiveBytes,
  claimsAt,
  createFakeReplayNamespace,
  createHarness,
  sha256Hex,
} from "./support.mjs";

const ARCHIVE_KEY = "candidates/123456789/456/2/candidate.tar";
const RECEIPT_KEY = "candidates/123456789/456/2/receipt.json";
const INSERT_ONLY = { etagDoesNotMatch: "*" };

test("valid upload stores archive and receipt insert-only with authenticated metadata", async () => {
  const h = createHarness();
  const body = archiveBytes(2, 9);
  const claims = claimsAt({ jti: "unique-jti-1" });

  const result = await h.send({ claims, body });

  assert.equal(result.status, 201);
  assert.deepEqual(result.json, {
    archive_key: ARCHIVE_KEY,
    receipt_key: RECEIPT_KEY,
    archive_sha256: sha256Hex(body),
    archive_size: body.length,
  });
  const puts = h.bucket.calls.filter((call) => call.op === "put");
  assert.deepEqual(
    puts.map((call) => call.key),
    [ARCHIVE_KEY, RECEIPT_KEY],
  );
  for (const call of puts) assert.deepEqual(call.options.onlyIf, INSERT_ONLY);
  assert.equal(puts[0].options.sha256, sha256Hex(body));

  const expectedMetadata = {
    repository: "luminusOS/hardware-support",
    repository_id: "123456789",
    workflow_ref: claims.workflow_ref,
    ref: "refs/heads/main",
    sha: "a".repeat(40),
    run_id: "456",
    run_attempt: "2",
    archive_sha256: sha256Hex(body),
    jti: "unique-jti-1",
  };
  assert.deepEqual(puts[0].options.customMetadata, expectedMetadata);
  assert.deepEqual(puts[1].options.customMetadata, expectedMetadata);
  assert.equal(puts[0].options.httpMetadata.contentType, "application/x-tar");

  const stored = h.bucket.objects.get(ARCHIVE_KEY);
  assert.ok(stored.bytes.equals(body));
  const receipt = JSON.parse(h.bucket.objects.get(RECEIPT_KEY).bytes.toString());
  assert.deepEqual(receipt, {
    schema: 1,
    archive_key: ARCHIVE_KEY,
    archive_sha256: sha256Hex(body),
    archive_size: body.length,
    jti: "unique-jti-1",
    ref: "refs/heads/main",
    repository: "luminusOS/hardware-support",
    repository_id: "123456789",
    run_attempt: "2",
    run_id: "456",
    received_at: NOW_S,
    sha: "a".repeat(40),
    workflow_ref: claims.workflow_ref,
  });
  assert.equal(h.replay.consumedCount(), 1);
});

test("object key ignores client-controlled routing hints", async () => {
  const h = createHarness();
  const result = await h.send({
    headers: {
      "x-object-key": "../../evil",
      "x-archive-key": "candidates/1/1/1/candidate.tar",
    },
  });
  assert.equal(result.status, 201);
  assert.deepEqual([...h.bucket.objects.keys()].sort(), [ARCHIVE_KEY, RECEIPT_KEY]);
});

test("sequential jti replay is refused without a second write", async () => {
  const h = createHarness();
  const token = h.issuer.mint(claimsAt({ jti: "replayed" }));
  assert.equal((await h.send({ token })).status, 201);
  const writes = h.bucket.calls.length;

  const second = await h.send({ token });

  assert.equal(second.status, 409);
  assert.equal(second.json.error.code, "token_replayed");
  assert.equal(h.bucket.calls.length, writes);
});

test("concurrent requests with one jti admit exactly one", async () => {
  const h = createHarness();
  const token = h.issuer.mint(claimsAt({ jti: "race" }));

  const results = await Promise.all(Array.from({ length: 24 }, () => h.send({ token })));

  assert.equal(results.filter((r) => r.status === 201).length, 1);
  const refused = results.filter((r) => r.status !== 201);
  assert.equal(refused.length, 23);
  for (const r of refused) {
    assert.equal(r.status, 409);
    assert.equal(r.json.error.code, "token_replayed");
  }
  assert.equal(h.bucket.objects.size, 2);
  assert.equal(h.replay.consumedCount(), 1);
});

test("concurrent distinct tokens for one attempt leave one archive and one receipt", async () => {
  const h = createHarness();
  const bodies = Array.from({ length: 8 }, (_, i) => archiveBytes(1, i + 1));

  const results = await Promise.all(
    bodies.map((body, i) =>
      h.send({ claims: claimsAt({ jti: `distinct-${i}` }), body }),
    ),
  );

  const winners = results.filter((r) => r.status === 201);
  assert.equal(winners.length, 1);
  for (const r of results.filter((r) => r.status !== 201)) {
    assert.equal(r.status, 409);
    assert.equal(r.json.error.code, "object_exists");
  }
  assert.equal(h.bucket.objects.size, 2);
  const winnerIndex = results.indexOf(winners[0]);
  assert.ok(h.bucket.objects.get(ARCHIVE_KEY).bytes.equals(bodies[winnerIndex]));
  const receipt = JSON.parse(h.bucket.objects.get(RECEIPT_KEY).bytes.toString());
  assert.equal(receipt.jti, `distinct-${winnerIndex}`);
  assert.equal(receipt.archive_sha256, sha256Hex(bodies[winnerIndex]));
});

test("an occupied archive key is refused and never overwritten", async () => {
  const h = createHarness();
  const original = archiveBytes(1, 1);
  await h.bucket.put(ARCHIVE_KEY, original);

  const result = await h.send({ body: archiveBytes(1, 2) });

  assert.equal(result.status, 409);
  assert.equal(result.json.error.code, "object_exists");
  assert.ok(h.bucket.objects.get(ARCHIVE_KEY).bytes.equals(original));
  assert.equal(h.bucket.objects.has(RECEIPT_KEY), false);
  assert.equal(h.bucket.calls.some((c) => c.op === "delete"), false);
});

test("a mismatching X-Archive-Sha256 is rejected and nothing is stored", async () => {
  const h = createHarness();
  const result = await h.send({ digest: sha256Hex("other bytes") });

  assert.equal(result.status, 400);
  assert.equal(result.json.error.code, "digest_mismatch");
  assert.equal(h.bucket.objects.size, 0);
});

test("a missing or malformed X-Archive-Sha256 is rejected before the jti is consumed", async () => {
  const h = createHarness();
  for (const digest of [null, "", "ABCDEF".repeat(11).slice(0, 64), "g".repeat(64), "a".repeat(63)]) {
    const result = await h.send({ digest });
    assert.equal(result.status, 400, String(digest));
    assert.equal(result.json.error.code, "invalid_digest_header");
  }
  assert.equal(h.bucket.objects.size, 0);
  assert.equal(h.replay.consumedCount(), 0);
});

test("a length mismatch in either direction stores nothing", async () => {
  const h = createHarness({ env: { MAX_ARCHIVE_BYTES: String(10 * RECORD) } });
  const longer = await h.send({
    body: archiveBytes(2),
    contentLength: RECORD,
    claims: claimsAt({ jti: "longer" }),
    digest: sha256Hex(archiveBytes(2)),
  });
  assert.equal(longer.status, 400);
  assert.equal(longer.json.error.code, "length_mismatch");

  const shorter = await h.send({
    body: archiveBytes(1),
    contentLength: 2 * RECORD,
    claims: claimsAt({ jti: "shorter" }),
    digest: sha256Hex(archiveBytes(1)),
  });
  assert.equal(shorter.status, 400);
  assert.equal(shorter.json.error.code, "length_mismatch");
  assert.equal(h.bucket.objects.size, 0);
});

test("an oversized Content-Length is refused with 413 before the body is read", async () => {
  const h = createHarness();
  let pulls = 0;
  const body = new ReadableStream(
    {
      pull(controller) {
        pulls += 1;
        controller.enqueue(new Uint8Array(RECORD));
      },
    },
    { highWaterMark: 0 },
  );

  const result = await h.send({
    body,
    contentLength: 5 * RECORD,
    digest: "0".repeat(64),
  });

  assert.equal(result.status, 413);
  assert.equal(result.json.error.code, "payload_too_large");
  assert.equal(pulls, 0);
  assert.equal(h.bucket.calls.length, 0);
  assert.equal(h.replay.consumedCount(), 0);
});

test("a body longer than its Content-Length stops being read early", async () => {
  const h = createHarness();
  let pulls = 0;
  const body = new ReadableStream(
    {
      pull(controller) {
        pulls += 1;
        if (pulls > 1000) return controller.close();
        controller.enqueue(new Uint8Array(RECORD));
      },
    },
    { highWaterMark: 0 },
  );

  const result = await h.send({
    body,
    contentLength: RECORD,
    digest: "0".repeat(64),
  });

  assert.equal(result.status, 400);
  assert.equal(result.json.error.code, "length_mismatch");
  assert.ok(pulls < 20, `read ${pulls} chunks`);
  assert.equal(h.bucket.objects.size, 0);
});

test("missing or invalid Content-Length is refused", async () => {
  const h = createHarness();
  const missing = await h.send({ body: archiveBytes(), contentLength: null });
  assert.equal(missing.status, 411);
  assert.equal(missing.json.error.code, "length_required");

  for (const value of ["abc", "-10240", "0", "10240.0", "010240", "10241"]) {
    const result = await h.send({ headers: { "content-length": value } });
    assert.equal(result.status, 400, value);
    assert.equal(result.json.error.code, "invalid_length", value);
  }
  assert.equal(h.bucket.calls.length, 0);
  assert.equal(h.replay.consumedCount(), 0);
});

test("a content-encoded body is refused", async () => {
  const h = createHarness();
  const result = await h.send({ headers: { "content-encoding": "gzip" } });
  assert.equal(result.status, 415);
  assert.equal(h.bucket.calls.length, 0);
});

test("only PUT on the exact route is served", async () => {
  const h = createHarness();
  for (const method of ["GET", "HEAD", "POST", "DELETE", "PATCH", "OPTIONS"]) {
    const result = await h.send({ method });
    assert.equal(result.status, 405, method);
    assert.equal(result.response.headers.get("allow"), "PUT");
  }
  for (const url of [
    "https://relay.example.test/",
    "https://relay.example.test/v1/candidates/",
    "https://relay.example.test/v1/candidates/extra",
    "https://relay.example.test/v1/candidate",
    "https://relay.example.test/v1/candidates?key=other",
  ]) {
    const result = await h.send({ url });
    assert.equal(result.status, 404, url);
    assert.equal(result.json.error.code, "not_found");
  }
  assert.equal(h.bucket.calls.length, 0);
});

test("misconfiguration fails closed even for a valid token", async () => {
  for (const env of [
    { ALLOWED_REPOSITORY_ID: "REPLACE_WITH_REPOSITORY_ID" },
    { OIDC_AUDIENCE: "REPLACE_WITH_RELAY_AUDIENCE" },
    { ALLOWED_SUBJECT: "REPLACE_WITH_OIDC_SUBJECT" },
    { OIDC_AUDIENCE: "" },
    { ALLOWED_REPOSITORY: "not a repository" },
    { ALLOWED_WORKFLOW: "build.yml" },
    { MAX_ARCHIVE_BYTES: String(513 * 1024 * 1024) },
    { MAX_ARCHIVE_BYTES: "10239" },
    { MAX_ARCHIVE_BYTES: "0x2800" },
    { ALLOWED_SUBJECT: undefined },
  ]) {
    const h = createHarness({ env });
    const result = await h.send({});
    assert.equal(result.status, 500, JSON.stringify(env));
    assert.equal(result.json.error.code, "misconfigured");
    assert.equal(h.bucket.calls.length, 0);
    assert.equal(h.replay.consumedCount(), 0);
  }
});

test("the contract maximum of 512 MiB is a valid limit and larger ones are not", async () => {
  const contractMaximum = createHarness({ env: { MAX_ARCHIVE_BYTES: String(512 << 20) } });
  assert.equal((await contractMaximum.send({})).status, 201);
  const defaulted = createHarness({ env: { MAX_ARCHIVE_BYTES: undefined } });
  assert.equal((await defaulted.send({})).status, 201);
});

test("R2 failure during the archive write stores nothing and leaves no receipt", async () => {
  const h = createHarness();
  h.bucket.failNextPut("candidate.tar");

  const result = await h.send({});

  assert.equal(result.status, 503);
  assert.equal(result.json.error.code, "storage_unavailable");
  assert.equal(h.bucket.objects.size, 0);
});

test("a receipt write failure rolls back only the archive this request created", async () => {
  const h = createHarness();
  h.bucket.failNextPut("receipt.json");

  const result = await h.send({});

  assert.equal(result.status, 502);
  assert.equal(h.bucket.objects.size, 0);
  const deletes = h.bucket.calls.filter((c) => c.op === "delete");
  assert.deepEqual(
    deletes.map((c) => c.key),
    [ARCHIVE_KEY],
  );
});

test("ambiguous receipt put that committed reconciles and keeps both objects", async () => {
  const h = createHarness();
  const put = h.bucket.put.bind(h.bucket);
  h.bucket.put = async (key, value, options) => {
    const result = await put(key, value, options);
    if (key === RECEIPT_KEY) throw new Error("lost response");
    return result;
  };
  const result = await h.send({});
  assert.equal(result.status, 201);
  assert.equal(h.bucket.objects.size, 2);
  assert.equal(h.bucket.calls.some((call) => call.op === "delete"), false);
});

test("failed receipt reconciliation read preserves archive", async () => {
  const h = createHarness();
  h.bucket.failNextPut("receipt.json");
  h.bucket.get = async () => { throw new Error("read failure"); };
  const result = await h.send({});
  assert.equal(result.status, 500);
  assert.equal(result.json.error.code, "receipt_reconciliation_failed");
  assert.equal(h.bucket.objects.has(ARCHIVE_KEY), true);
  assert.equal(h.bucket.calls.some((call) => call.op === "delete"), false);
});

test("ambiguous receipt put with foreign or invalid receipt preserves archive", async () => {
  for (const foreign of ['{"jti":"other"}', "invalid json"]) {
    const h = createHarness();
    h.bucket.failNextPut("receipt.json");
    h.bucket.get = async () => ({ size: foreign.length, text: async () => foreign });
    const result = await h.send({});
    assert.equal(result.status, 409);
    assert.equal(result.json.error.code, "receipt_conflict");
    assert.equal(h.bucket.objects.has(ARCHIVE_KEY), true);
    assert.equal(h.bucket.calls.some((call) => call.op === "delete"), false);
  }
});

test("an already-present receipt is never overwritten and the new archive is preserved", async () => {
  const h = createHarness();
  const existing = Buffer.from("{}\n");
  await h.bucket.put(RECEIPT_KEY, existing);

  const result = await h.send({});

  assert.equal(result.status, 409);
  assert.equal(result.json.error.code, "object_exists");
  assert.ok(h.bucket.objects.get(RECEIPT_KEY).bytes.equals(existing));
  assert.equal(h.bucket.objects.has(ARCHIVE_KEY), true);
  assert.equal(h.bucket.calls.some((c) => c.op === "delete"), false);
});

test("an unavailable replay guard fails closed before any write", async () => {
  const h = createHarness();
  h.env.JTI_REPLAY_GUARD = createFakeReplayNamespace({ failWith: new Error("DO down") });

  const result = await h.send({});

  assert.equal(result.status, 503);
  assert.equal(result.json.error.code, "replay_guard_unavailable");
  assert.equal(h.bucket.calls.length, 0);
});

test("the replay guard shard is derived from the jti hash and retention outlives the token", async () => {
  const h = createHarness();
  const claims = claimsAt({ jti: "shard-me" });
  await h.send({ claims });
  const hash = sha256Hex("shard-me");
  assert.deepEqual(h.replay.names, [
    `jti-shard-${hash[0]}`,
    `attempt-${claims.repository_id}-${claims.run_id}-${claims.run_attempt}`,
  ]);
  const { state } = [...h.replay.guards.values()][0];
  const row = state.db.prepare("SELECT jti_sha256, retain_until FROM consumed_jti").get();
  assert.equal(row.jti_sha256, hash);
  assert.ok(row.retain_until > claims.exp);
});

test("errors never echo the token or internal details and logs omit credentials", async () => {
  const h = createHarness();
  const token = h.issuer.mint(claimsAt({ ref: "refs/heads/dev" }));
  const rejected = await h.send({ token });
  assert.equal(rejected.status, 401);
  assert.deepEqual(Object.keys(rejected.json), ["error"]);
  assert.deepEqual(Object.keys(rejected.json.error).sort(), ["code", "message"]);
  assert.equal(rejected.response.headers.get("cache-control"), "no-store");
  assert.equal(rejected.response.headers.get("www-authenticate"), "Bearer");

  h.bucket.failNextPut("candidate.tar", new Error("secret-internal-detail"));
  const failed = await h.send({});
  assert.equal(failed.status, 503);
  assert.ok(!failed.text.includes("secret-internal-detail"));
  assert.ok(!failed.text.includes("at "));
  const logText = JSON.stringify(h.logs);
  assert.ok(!logText.includes(token));
  assert.ok(!logText.includes("Bearer "));
  assert.ok(h.logs.length > 0);
});

test("maximum-size authenticated metadata fits the R2 custom metadata budget", async () => {
  const repository = `${"o".repeat(39)}/${"r".repeat(99)}`;
  const workflow = `.github/workflows/${"w".repeat(90)}.yml`;
  const h = createHarness({
    env: {
      ALLOWED_REPOSITORY: repository,
      ALLOWED_WORKFLOW: workflow,
      ALLOWED_SUBJECT: `repo:${repository}:ref:refs/heads/main`,
    },
  });
  const claims = claimsAt({
    repository,
    workflow_ref: `${repository}/${workflow}@refs/heads/main`,
    sub: `repo:${repository}:ref:refs/heads/main`,
    jti: "j".repeat(256),
    run_id: "9223372036854775807",
    run_attempt: "9223372036854775807",
  });
  const result = await h.send({ claims });
  assert.equal(result.status, 201);
  const metadata = h.bucket.calls.find((c) => c.op === "put").options.customMetadata;
  const size = Object.entries(metadata).reduce((n, [k, v]) => n + k.length + v.length, 0);
  assert.ok(size < 2048, `metadata size ${size}`);
});
