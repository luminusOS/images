import assert from "node:assert/strict";
import { test } from "node:test";

import { JwksCache, JwksUnavailableError } from "../src/jwks.js";
import { meterBody } from "../src/meter.js";
import { digestWorkerStream, fetchGithubJwks } from "../src/platform.js";
import { parseStrictJson } from "../src/strict-json.js";
import { createIssuer } from "./support.mjs";

const encode = (value) => Buffer.from(JSON.stringify(value));

test("JWKS fetch uses manual redirects and rejects 3xx responses", async (t) => {
  let calls = 0;
  t.mock.method(globalThis, "fetch", async (_url, options) => {
    calls++;
    assert.equal(options.redirect, "manual");
    return new Response(null, { status: 302, headers: { location: "https://example.com/" } });
  });
  await assert.rejects(fetchGithubJwks, /JWKS status 302/);
  assert.equal(calls, 1);
});

test("worker digest pipes directly to DigestStream and returns its digest", async (t) => {
  const destination = { digest: Promise.resolve(Uint8Array.from([0, 15, 255]).buffer) };
  let algorithm;
  const original = Object.getOwnPropertyDescriptor(globalThis.crypto, "DigestStream");
  Object.defineProperty(globalThis.crypto, "DigestStream", { configurable: true, value: function (name) {
    algorithm = name;
    return destination;
  } });
  t.after(() => {
    if (original) Object.defineProperty(globalThis.crypto, "DigestStream", original);
    else delete globalThis.crypto.DigestStream;
  });
  let piped;
  const body = { async pipeTo(target) { piped = target; } };
  assert.equal(await digestWorkerStream(body), "000fff");
  assert.equal(algorithm, "SHA-256");
  assert.equal(piped, destination);
});

function makeCache(overrides = {}) {
  const state = { now: 1_000_000, fetches: 0, document: null, failure: null };
  const cache = new JwksCache({
    fetchJwks: async () => {
      state.fetches += 1;
      if (state.failure) throw state.failure;
      return state.document;
    },
    now: () => state.now,
    ...overrides,
  });
  return { cache, state };
}

test("keys are cached per kid and refreshed only after the TTL", async () => {
  const issuer = createIssuer();
  const { cache, state } = makeCache();
  state.document = encode({ keys: [issuer.jwk] });
  assert.ok(await cache.getKey("key-1"));
  assert.ok(await cache.getKey("key-1"));
  assert.equal(state.fetches, 1);
  state.now += 11 * 60_000;
  assert.ok(await cache.getKey("key-1"));
  assert.equal(state.fetches, 2);
});

test("unknown kids refetch at most once per cooldown and concurrent lookups share a fetch", async () => {
  const issuer = createIssuer();
  const { cache, state } = makeCache();
  state.document = encode({ keys: [issuer.jwk] });
  const results = await Promise.all(Array.from({ length: 10 }, () => cache.getKey("nope")));
  assert.deepEqual(results, Array(10).fill(null));
  assert.equal(state.fetches, 1);
  assert.equal(await cache.getKey("other"), null);
  assert.equal(state.fetches, 1);
  state.now += 61_000;
  assert.equal(await cache.getKey("other"), null);
  assert.equal(state.fetches, 2);
});

test("stale keys serve through a fetch failure only until the hard age limit", async () => {
  const issuer = createIssuer();
  const { cache, state } = makeCache();
  state.document = encode({ keys: [issuer.jwk] });
  assert.ok(await cache.getKey("key-1"));
  state.failure = new Error("down");
  state.now += 11 * 60_000;
  assert.ok(await cache.getKey("key-1"));
  state.now += 2 * 60 * 60_000;
  await assert.rejects(() => cache.getKey("key-1"), JwksUnavailableError);
});

test("a cold cache with a failing fetch is unavailable, not empty", async () => {
  const { cache, state } = makeCache();
  state.failure = new Error("down");
  await assert.rejects(() => cache.getKey("key-1"), JwksUnavailableError);
});

test("malformed or oversized JWKS documents are unavailable", async () => {
  for (const document of [
    Buffer.from("not json"),
    encode([]),
    encode({}),
    encode({ keys: "x" }),
    encode({ keys: [], extra: 1 }),
    Buffer.alloc(70_000, 32),
  ]) {
    const { cache, state } = makeCache();
    state.document = document;
    await assert.rejects(() => cache.getKey("key-1"), JwksUnavailableError);
  }
});

test("only well-formed RSA keys of 2048 to 4096 bits with e=65537 are usable", async () => {
  const good = createIssuer({ kid: "good" });
  const weak = createIssuer({ kid: "weak", modulusLength: 1024 });
  const { cache, state } = makeCache();
  state.document = encode({
    keys: [
      good.jwk,
      weak.jwk,
      { ...good.jwk, kid: "e3", e: "Aw" },
      { ...good.jwk, kid: "sign-use", use: "enc" },
      { ...good.jwk, kid: "alg", alg: "RS512" },
      { ...good.jwk, kid: "extra", d: "secret" },
    ],
  });
  assert.ok(await cache.getKey("good"));
  for (const kid of ["weak", "e3", "sign-use", "alg", "extra"]) {
    state.now += 61_000;
    assert.equal(await cache.getKey(kid), null, kid);
  }
});

test("strict JSON accepts ordinary documents", () => {
  const value = parseStrictJson('{"a":[1,2.5,-3e2,true,false,null],"b":{"c":"d\\u00e9\\ud83d\\ude00"}}');
  assert.deepEqual(JSON.parse(JSON.stringify(value)), {
    a: [1, 2.5, -300, true, false, null],
    b: { c: "dé😀" },
  });
});

test("strict JSON rejects ambiguous or non-standard input", () => {
  for (const text of [
    '{"a":1,"a":2}',
    '{"a":{"b":1,"b":2}}',
    '{"a":1}{"b":2}',
    '{"a":1} x',
    "{'a':1}",
    '{"a":NaN}',
    '{"a":Infinity}',
    '{"a":1e999}',
    '{"a":"\\ud800"}',
    '{"\\udc00":1}',
    '{"a":"\u0001"}',
    '{"a":01}',
    '{"a":}',
    "",
    '{"a":' + "[".repeat(100) + "]".repeat(100) + "}",
  ]) {
    assert.throws(() => parseStrictJson(text), SyntaxError, text.slice(0, 40));
  }
});

test("strict JSON keeps __proto__ as an ordinary member", () => {
  const value = parseStrictJson('{"__proto__":{"polluted":true}}');
  assert.equal(Object.getPrototypeOf(value), null);
  assert.equal({}.polluted, undefined);
});

function chunked(chunks) {
  let index = 0;
  return new ReadableStream({
    pull(controller) {
      if (index >= chunks.length) return controller.close();
      controller.enqueue(chunks[index++]);
    },
  });
}

const sink = async (stream) => {
  const parts = [];
  for await (const part of stream) parts.push(Buffer.from(part));
  return Buffer.concat(parts);
};

const nodeDigest = async () => {
  const { createHash } = await import("node:crypto");
  const hash = createHash("sha256");
  return {
    update: async (chunk) => void hash.update(chunk),
    finalize: async () => hash.digest("hex"),
  };
};

test("meterBody passes bytes through and reports exact count and digest", async () => {
  const { createHash } = await import("node:crypto");
  const data = [Buffer.from("hello "), Buffer.from("world")];
  const metered = meterBody(chunked(data), {
    expectedLength: 11,
    limit: 100,
    digest: await nodeDigest(),
  });
  assert.equal((await sink(metered.stream)).toString(), "hello world");
  assert.deepEqual(metered.result, {
    complete: true,
    failure: null,
    bytes: 11,
    sha256: createHash("sha256").update("hello world").digest("hex"),
  });
});

test("meterBody fails on overrun, underrun and over-limit bodies and stops reading", async () => {
  for (const [chunks, expectedLength, limit, failure] of [
    [[Buffer.alloc(10), Buffer.alloc(10)], 10, 100, "length"],
    [[Buffer.alloc(5)], 10, 100, "length"],
    [[Buffer.alloc(60), Buffer.alloc(60)], 120, 100, "limit"],
  ]) {
    const metered = meterBody(chunked(chunks), {
      expectedLength,
      limit,
      digest: await nodeDigest(),
    });
    await assert.rejects(() => sink(metered.stream));
    assert.equal(metered.result.failure, failure);
    assert.equal(metered.result.complete, false);
  }
});
