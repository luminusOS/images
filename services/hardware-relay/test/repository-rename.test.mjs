import assert from "node:assert/strict";
import { test } from "node:test";

import { claimsAt, createHarness, sha256Hex } from "./support.mjs";

const repositoryId = "1474434141";
const workflow = ".github/workflows/nvidia-open-handoff.yml";
const owner = "luminusOS";
const names = ["hardware-support", "system-extensions"];

function identity(name) {
  const repository = `${owner}/${name}`;
  return {
    repository,
    repository_id: repositoryId,
    sub: `repo:${owner}@61036387/${name}@${repositoryId}:ref:refs/heads/main`,
    workflow_ref: `${repository}/${workflow}@refs/heads/main`,
  };
}

function environment(name) {
  const value = identity(name);
  return {
    OIDC_AUDIENCE: "luminusos-hardware-relay-staging",
    ALLOWED_REPOSITORY: value.repository,
    ALLOWED_REPOSITORY_ID: value.repository_id,
    ALLOWED_SUBJECT: value.sub,
    ALLOWED_WORKFLOW: workflow,
  };
}

test("a coordinated identity cut and rollback fail closed on mixed claims", async () => {
  const h = createHarness({ env: environment(names[0]) });
  let firstToken;
  for (const [index, configured] of [names[0], names[1], names[0]].entries()) {
    const other = configured === names[0] ? names[1] : names[0];
    Object.assign(h.env, environment(configured));
    const expected = identity(configured);
    const alternate = identity(other);
    const originalCalls = h.bucket.calls.length;
    const originalConsumed = h.replay.consumedCount();

    for (const field of ["repository", "sub", "workflow_ref"]) {
      const calls = h.bucket.calls.length;
      const consumed = h.replay.consumedCount();
      const claims = claimsAt({
        ...expected,
        aud: "luminusos-hardware-relay-staging",
        [field]: alternate[field],
      });
      assert.equal((await h.send({ claims })).status, 401, `${configured}: ${field}`);
      assert.equal(h.bucket.calls.length, calls);
      assert.equal(h.replay.consumedCount(), consumed);
    }

    const wrongId = claimsAt({
      ...expected,
      aud: "luminusos-hardware-relay-staging",
      repository_id: "1474434142",
    });
    assert.equal((await h.send({ claims: wrongId })).status, 401);
    assert.equal(h.bucket.calls.length, originalCalls);
    assert.equal(h.replay.consumedCount(), originalConsumed);

    if (index === 1) {
      const reusedAttempt = claimsAt({
        ...expected,
        aud: "luminusos-hardware-relay-staging",
        run_id: "456",
      });
      const duplicate = await h.send({ claims: reusedAttempt });
      assert.equal(duplicate.status, 409, "attempt remains locked");
      assert.equal(duplicate.json.error.code, "object_exists");
    }

    const valid = claimsAt({
      ...expected,
      aud: "luminusos-hardware-relay-staging",
      run_id: String(456 + index),
    });
    const token = h.issuer.mint(valid);
    if (index === 0) firstToken = token;
    assert.equal((await h.send({ token })).status, 201, configured);
    if (index === 2) {
      const replayed = await h.send({ token: firstToken });
      assert.equal(replayed.status, 409, "replay survives rollback");
      assert.equal(replayed.json.error.code, "token_replayed");
    }
  }
});

test("synthetic multipart sessions retain identity across cut and rollback", async () => {
  const h = createHarness({ env: environment(names[0]) });
  const archive = Buffer.alloc(10240, 7);
  const base = "https://relay.example.test/v1/candidates/multipart";
  const makeClaims = (name, run, changes = {}) => claimsAt({
    ...identity(name),
    aud: "luminusos-hardware-relay-staging",
    run_id: String(run),
    ...changes,
  });
  const init = (claims) => h.send({
    method: "POST", url: `${base}/init`, claims, digest: null,
    headers: { "content-type": "application/json" },
    body: Buffer.from(JSON.stringify({
      archive_sha256: sha256Hex(archive), total_bytes: archive.length, part_size: 5 * 1024 * 1024,
    })),
  });
  const part = (id, claims) => h.send({
    method: "PUT", url: `${base}/${id}/parts/1`, claims, digest: null,
    headers: { "x-part-sha256": sha256Hex(archive) }, body: archive,
  });
  const complete = (id, claims) => h.send({
    method: "POST", url: `${base}/${id}/complete`, claims, digest: null, body: null,
  });

  for (const [index, origin] of names.entries()) {
    const other = names[1 - index];
    const run = 600 + index;
    Object.assign(h.env, environment(origin));
    for (const field of ["repository", "sub", "workflow_ref", "repository_id"]) {
      const wrong = field === "repository_id" ? "1474434142" : identity(other)[field];
      const calls = h.bucket.calls.length;
      const consumed = h.replay.consumedCount();
      assert.equal((await init(makeClaims(origin, run, { [field]: wrong }))).status, 401);
      assert.equal(h.bucket.calls.length, calls);
      assert.equal(h.replay.consumedCount(), consumed);
    }
    const started = await init(makeClaims(origin, run));
    assert.equal(started.status, 201, started.text);
    const id = started.json.upload_id;
    const key = `candidates/${repositoryId}/${run}/2`;
    const guard = h.replay.getGuard(`attempt-${repositoryId}-${run}-2`);
    const lock = () => guard.state.db.prepare("SELECT mode, state FROM attempt_locks").get();
    assert.deepEqual({ ...lock() }, { mode: "multipart", state: "active" });
    assert.equal((await init(makeClaims(origin, run))).status, 409);

    Object.assign(h.env, environment(other));
    for (const action of [part, complete]) {
      for (const field of ["repository", "sub", "workflow_ref", "repository_id"]) {
        const wrong = field === "repository_id" ? "1474434142" : identity(origin)[field];
        const calls = h.bucket.calls.length;
        const consumed = h.replay.consumedCount();
        assert.equal((await action(id, makeClaims(other, run, { [field]: wrong }))).status, 401);
        assert.equal(h.bucket.calls.length, calls);
        assert.equal(h.replay.consumedCount(), consumed);
      }
      assert.equal((await action(id, makeClaims(origin, run))).status, 401);
      assert.equal((await action(id, makeClaims(other, run))).status, 404);
    }
    assert.equal((await init(makeClaims(other, run))).status, 409);
    assert.equal(h.bucket.objects.has(`${key}/candidate.tar`), false);
    assert.equal(h.bucket.objects.has(`${key}/receipt.json`), false);
    assert.deepEqual({ ...lock() }, { mode: "multipart", state: "active" });

    Object.assign(h.env, environment(origin));
    assert.equal((await part(id, makeClaims(origin, run))).status, 201);
    assert.equal((await complete(id, makeClaims(origin, run))).status, 201);
    assert.deepEqual(h.bucket.objects.get(`${key}/candidate.tar`).bytes, archive);
    const receipt = JSON.parse(h.bucket.objects.get(`${key}/receipt.json`).bytes.toString());
    assert.equal(receipt.repository, identity(origin).repository);
    assert.equal(receipt.repository_id, repositoryId);
    assert.equal(receipt.workflow_ref, identity(origin).workflow_ref);
    assert.deepEqual({ ...lock() }, { mode: "multipart", state: "committed" });
    assert.equal((await init(makeClaims(origin, run))).status, 409);
  }
});
