import assert from "node:assert/strict";
import { test } from "node:test";
import { JtiReplayGuard } from "../src/replay-guard.js";
import { createFakeDurableObjectState, NOW_S } from "./support.mjs";

const identity = {
  repositoryId: "123",
  runId: "456",
  runAttempt: "1",
  sha: "a".repeat(40),
  workflowRef: "owner/repo/.github/workflows/build.yml@refs/heads/main",
};

function setup(env = {}) {
  const state = createFakeDurableObjectState();
  const guard = new JtiReplayGuard(state, env);
  guard.currentTimeSeconds = () => NOW_S;
  return { guard, state };
}

const session = {
  identity,
  uploadId: "upload-1",
  archiveKey: "archive",
  receiptKey: "receipt",
  archiveSha256: "b".repeat(64),
  totalBytes: 11,
  partSize: 5,
  partCount: 3,
  expiresAt: NOW_S + 100,
};

test("attempt locks exclude single and multipart in both directions", async () => {
  const { guard } = setup();
  assert.equal(await guard.beginSingleAttempt({ identity, archiveKey: "archive", receiptKey: "receipt" }), "acquired");
  assert.equal(await guard.initMultipartSession(session), "object_exists");
  await guard.finishSingleAttempt({ identity, state: "aborted" });
  assert.equal(await guard.initMultipartSession(session), "acquired");
  assert.equal(await guard.beginSingleAttempt({ identity, archiveKey: "archive", receiptKey: "receipt" }), "object_exists");
});

test("alarm aborts only expired active sessions and retains live replay entries", async () => {
  const aborted = [];
  const { guard, state } = setup({
    RELAY_BUCKET: {
      resumeMultipartUpload(key, uploadId) {
        return { abort: async () => aborted.push({ key, uploadId }) };
      },
    },
  });
  await guard.consume("d".repeat(64), NOW_S + 300);
  await guard.initMultipartSession({ ...session, expiresAt: NOW_S + 1 });
  guard.currentTimeSeconds = () => NOW_S + 2;
  await guard.alarm();
  assert.deepEqual(aborted, [{ key: "archive", uploadId: "upload-1" }]);
  assert.equal(state.db.prepare("SELECT state FROM attempt_locks").get().state, "aborted");
  assert.equal(state.db.prepare("SELECT COUNT(*) AS n FROM consumed_jti").get().n, 1);
});

test("completion requires identity and all uploaded parts and is exclusive", async () => {
  const { guard } = setup();
  const other = { ...identity, sha: "c".repeat(40) };
  const part = (partNumber, byteLength) => ({ uploadId: session.uploadId, identity, partNumber, byteLength });
  assert.equal(await guard.initMultipartSession(session), "acquired");
  assert.equal(await guard.beginMultipartPart({ ...part(1, 5), identity: other }), "invalid_session");
  assert.equal(await guard.beginMultipartPart(part(4, 5)), "invalid_part_number");
  assert.equal(await guard.beginMultipartPart(part(3, 5)), "invalid_length");
  assert.ok(await guard.beginMultipartPart(part(1, 5)));
  assert.equal(await guard.beginMultipartPart(part(1, 5)), "part_exists");
  assert.equal(await guard.beginMultipartComplete({ uploadId: session.uploadId, identity }), "incomplete");
  assert.equal(await guard.commitMultipartPart({ ...part(1, 5), etag: "e1", partSha256: "c".repeat(64) }), "committed");
  assert.equal(await guard.beginMultipartPart(part(1, 5)), "part_exists");
  for (const [partNumber, length] of [[2, 5], [3, 1]]) {
    assert.ok(await guard.beginMultipartPart(part(partNumber, length)));
    if (partNumber === 2) {
      assert.equal(await guard.beginMultipartComplete({ uploadId: session.uploadId, identity }), "incomplete");
      await guard.releaseMultipartPart(part(2, 5));
      assert.ok(await guard.beginMultipartPart(part(2, 5)));
    }
    await guard.commitMultipartPart({ ...part(partNumber, length), etag: `e${partNumber}`, partSha256: "c".repeat(64) });
  }
  assert.equal(await guard.beginMultipartComplete({ uploadId: session.uploadId, identity: other }), "invalid_session");
  const result = await guard.beginMultipartComplete({ uploadId: session.uploadId, identity });
  assert.deepEqual(result.parts.map((p) => p.etag), ["e1", "e2", "e3"]);
  assert.equal(await guard.beginMultipartComplete({ uploadId: session.uploadId, identity }), "invalid_session");
  assert.equal(await guard.beginMultipartPart(part(1, 5)), "invalid_session");
  assert.equal(await guard.beginSingleAttempt({ identity, archiveKey: "archive", receiptKey: "receipt" }), "object_exists");
  await guard.finishMultipartSession({ uploadId: session.uploadId, state: "committed" });
  assert.equal(await guard.initMultipartSession({ ...session, uploadId: "upload-2" }), "object_exists");
});

test("an aborted attempt can be reserved again and duplicate upload ids are refused", async () => {
  const { guard, state } = setup();
  assert.equal(await guard.initMultipartSession(session), "acquired");
  assert.ok(await guard.beginMultipartPart({ uploadId: session.uploadId, identity, partNumber: 1, byteLength: 5 }));
  assert.equal(await guard.beginMultipartComplete({ uploadId: session.uploadId, identity }), "incomplete");
  guard.currentTimeSeconds = () => NOW_S + 1000;
  assert.equal(await guard.beginMultipartPart({ uploadId: session.uploadId, identity, partNumber: 2, byteLength: 5 }), "invalid_session");
  guard.currentTimeSeconds = () => NOW_S;
  state.db.prepare("UPDATE attempt_locks SET state='aborted'").run();
  assert.equal(await guard.initMultipartSession({ ...session, uploadId: "upload-2" }), "acquired");
  assert.equal(state.db.prepare("SELECT COUNT(*) AS n FROM multipart_parts").get().n, 0);
  assert.equal(await guard.initMultipartSession({ ...session, uploadId: "upload-2", identity: { ...identity, runAttempt: "2" } }), "object_exists");
});
