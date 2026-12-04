import assert from "node:assert/strict";
import { test } from "node:test";

import { JtiReplayGuard } from "../src/replay-guard.js";
import { NOW_S, createFakeDurableObjectState, sha256Hex } from "./support.mjs";

function createGuard({ state = createFakeDurableObjectState(), now = { value: NOW_S } } = {}) {
  const guard = new JtiReplayGuard(state, {});
  guard.currentTimeSeconds = () => now.value;
  return { guard, state, now };
}

const hash = (name) => sha256Hex(name);

async function fireAlarm(guard, state) {
  await state.storage.deleteAlarm();
  await guard.alarm();
}

test("first consume wins and every later attempt is a replay", async () => {
  const { guard } = createGuard();
  assert.equal(await guard.consume(hash("a"), NOW_S + 400), "consumed");
  assert.equal(await guard.consume(hash("a"), NOW_S + 400), "replay");
  assert.equal(await guard.consume(hash("b"), NOW_S + 400), "consumed");
});

test("concurrent consumes of one jti produce exactly one winner", async () => {
  const { guard } = createGuard();
  const results = await Promise.all(
    Array.from({ length: 64 }, () => guard.consume(hash("race"), NOW_S + 400)),
  );
  assert.equal(results.filter((r) => r === "consumed").length, 1);
  assert.equal(results.filter((r) => r === "replay").length, 63);
});

test("consumed jtis survive a restart of the object", async () => {
  const state = createFakeDurableObjectState();
  const first = createGuard({ state });
  assert.equal(await first.guard.consume(hash("durable"), NOW_S + 400), "consumed");
  const restarted = createGuard({ state });
  assert.equal(await restarted.guard.consume(hash("durable"), NOW_S + 400), "replay");
});

test("an alarm is armed for the earliest retention deadline", async () => {
  const { guard, state } = createGuard();
  await guard.consume(hash("a"), NOW_S + 400);
  assert.equal(await state.storage.getAlarm(), (NOW_S + 400) * 1000);
  await guard.consume(hash("b"), NOW_S + 100);
  assert.equal(await state.storage.getAlarm(), (NOW_S + 100) * 1000);
  await guard.consume(hash("c"), NOW_S + 900);
  assert.equal(await state.storage.getAlarm(), (NOW_S + 100) * 1000);
});

test("the alarm removes only expired entries and re-arms for the rest", async () => {
  const { guard, state, now } = createGuard();
  await guard.consume(hash("short"), NOW_S + 100);
  await guard.consume(hash("long"), NOW_S + 900);

  now.value = NOW_S + 100;
  await fireAlarm(guard, state);

  const rows = state.db.prepare("SELECT jti_sha256 FROM consumed_jti").all();
  assert.deepEqual(rows.map((r) => r.jti_sha256), [hash("long")]);
  assert.equal(await state.storage.getAlarm(), (NOW_S + 900) * 1000);
  assert.equal(await guard.consume(hash("long"), NOW_S + 900), "replay");
  assert.equal(await guard.consume(hash("short"), NOW_S + 1000), "consumed");

  now.value = NOW_S + 2000;
  await fireAlarm(guard, state);
  assert.equal(state.db.prepare("SELECT COUNT(*) AS n FROM consumed_jti").get().n, 0);
  assert.equal(await state.storage.getAlarm(), null);
});

test("an entry is never deleted before its retention deadline", async () => {
  const { guard, state, now } = createGuard();
  await guard.consume(hash("live"), NOW_S + 400);
  now.value = NOW_S + 399;
  await fireAlarm(guard, state);
  assert.equal(state.db.prepare("SELECT COUNT(*) AS n FROM consumed_jti").get().n, 1);
});

test("invalid arguments are refused without storing anything", async () => {
  const { guard, state } = createGuard();
  for (const [jti, until] of [
    ["not-hex", NOW_S + 400],
    [hash("a").toUpperCase(), NOW_S + 400],
    [hash("a"), NOW_S],
    [hash("a"), NOW_S - 5],
    [hash("a"), NOW_S + 1.5],
    [hash("a"), "soon"],
    [hash("a"), NOW_S + 86_400 * 30],
    [7, NOW_S + 400],
  ]) {
    await assert.rejects(() => guard.consume(jti, until), RangeError, `${jti} ${until}`);
  }
  assert.equal(state.db.prepare("SELECT COUNT(*) AS n FROM consumed_jti").get().n, 0);
});
