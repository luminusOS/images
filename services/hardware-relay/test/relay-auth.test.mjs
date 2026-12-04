import assert from "node:assert/strict";
import { test } from "node:test";

import {
  BASE_CLAIMS,
  NOW_S,
  base64Url,
  claimsAt,
  createHarness,
  createIssuer,
} from "./support.mjs";

async function assertRejected(h, options, label) {
  const calls = h.bucket.calls.length;
  const consumed = h.replay.consumedCount();
  const result = await h.send(options);
  assert.equal(result.status, 401, label);
  assert.equal(result.json.error.code, "invalid_token", label);
  assert.equal(h.bucket.calls.length, calls, `${label}: wrote to R2`);
  assert.equal(h.replay.consumedCount(), consumed, `${label}: consumed jti`);
}

test("GitHub direct workflow token accepts x5t and matching job workflow claims", async () => {
  const h = createHarness();
  const claims = claimsAt({
    job_workflow_ref: BASE_CLAIMS.workflow_ref,
    job_workflow_sha: BASE_CLAIMS.sha,
  });
  const token = h.issuer.mint(claims, {
    header: { alg: "RS256", typ: "JWT", kid: h.issuer.kid, x5t: "AQIDBA" },
  });
  assert.equal((await h.send({ token })).status, 201);
});

test("x5t is only nonempty canonical base64url metadata, never a verification key", async () => {
  const h = createHarness();
  for (const x5t of ["", null, 42, {}, "A", "a=", "!!"]) {
    const token = h.issuer.mint(claimsAt(), {
      header: { alg: "RS256", typ: "JWT", kid: h.issuer.kid, x5t },
    });
    await assertRejected(h, { token }, `x5t ${JSON.stringify(x5t)}`);
  }
  for (const extra of [{ jwk: {} }, { jku: "https://evil" }, { x5u: "https://evil" }, { crit: ["x5t"] }]) {
    const token = h.issuer.mint(claimsAt(), {
      header: { alg: "RS256", typ: "JWT", kid: h.issuer.kid, x5t: "AQIDBA", ...extra },
    });
    await assertRejected(h, { token }, JSON.stringify(extra));
  }
  const token = h.issuer.mint(claimsAt(), {
    header: { alg: "RS256", typ: "JWT", x5t: "AQIDBA" },
  });
  await assertRejected(h, { token }, "missing kid");
  const forged = h.issuer.mint(claimsAt(), {
    header: { alg: "RS256", typ: "JWT", kid: h.issuer.kid, x5t: "AQIDBA" },
    key: createIssuer().privateKey,
  });
  await assertRejected(h, { token: forged }, "x5t does not bypass signature verification");
});

test("job workflow claims must form a matching direct-invocation pair", async () => {
  const h = createHarness();
  for (const overrides of [
    { job_workflow_ref: BASE_CLAIMS.workflow_ref },
    { job_workflow_sha: BASE_CLAIMS.sha },
    { job_workflow_ref: "other/repo/.github/workflows/test.yml@refs/heads/main", job_workflow_sha: BASE_CLAIMS.sha },
    { job_workflow_ref: BASE_CLAIMS.workflow_ref, job_workflow_sha: "c".repeat(40) },
    { job_workflow_ref: "", job_workflow_sha: BASE_CLAIMS.sha },
    { job_workflow_ref: BASE_CLAIMS.workflow_ref, job_workflow_sha: null },
  ]) {
    await assertRejected(h, { claims: claimsAt(overrides) }, JSON.stringify(overrides));
  }
  assert.equal((await h.send({ claims: claimsAt({
    job_workflow_ref: BASE_CLAIMS.workflow_ref,
    job_workflow_sha: BASE_CLAIMS.sha,
  }) })).status, 201);
});

test("claims outside the configured policy are refused without side effects", async () => {
  const h = createHarness();
  const cases = {
    expired: { exp: NOW_S - 1 },
    "expires exactly now": { exp: NOW_S },
    "not yet valid": { nbf: NOW_S + 120 },
    "issued in the future": { iat: NOW_S + 120 },
    "lifetime above ten minutes": { iat: NOW_S - 1, exp: NOW_S + 700 },
    "wrong issuer": { iss: "https://evil.example" },
    "wrong audience": { aud: "someone-else" },
    "audience array": { aud: [BASE_CLAIMS.aud] },
    "wrong subject": { sub: "repo:luminusOS/hardware-support:ref:refs/heads/dev" },
    "wrong repository": { repository: "luminusOS/other" },
    "wrong repository id": { repository_id: "42" },
    "numeric repository id": { repository_id: 123456789 },
    "non-canonical repository id": { repository_id: "0123456789" },
    "wrong workflow": {
      workflow_ref: "luminusOS/hardware-support/.github/workflows/other.yml@refs/heads/main",
    },
    "workflow on other ref": {
      workflow_ref:
        "luminusOS/hardware-support/.github/workflows/build-candidate.yml@refs/heads/dev",
    },
    "non-main branch": { ref: "refs/heads/dev" },
    "tag ref": { ref: "refs/tags/v1" },
    "wrong event": { event_name: "pull_request" },
    "short sha": { sha: "a".repeat(39) },
    "uppercase sha": { sha: "A".repeat(40) },
    "non-canonical run id": { run_id: "0456" },
    "zero run id": { run_id: "0" },
    "oversized run id": { run_id: "9223372036854775808" },
    "numeric run id": { run_id: 456 },
    "non-canonical attempt": { run_attempt: "02" },
    "empty jti": { jti: "" },
    "non-string jti": { jti: 7 },
    "oversized jti": { jti: "j".repeat(257) },
    "non-ascii jti": { jti: "jti-é" },
    "reusable workflow": { job_workflow_ref: "other/repo/.github/workflows/x.yml@main" },
    "reusable workflow sha": { job_workflow_sha: "c".repeat(40) },
    "fractional exp": { exp: NOW_S + 10.5 },
  };
  for (const [label, overrides] of Object.entries(cases)) {
    await assertRejected(h, { claims: claimsAt(overrides) }, label);
  }
});

test("each required claim is mandatory", async () => {
  const h = createHarness();
  for (const name of [
    "iss",
    "aud",
    "sub",
    "exp",
    "nbf",
    "iat",
    "jti",
    "repository",
    "repository_id",
    "workflow_ref",
    "ref",
    "sha",
    "run_id",
    "run_attempt",
    "event_name",
  ]) {
    await assertRejected(h, { claims: claimsAt({ [name]: undefined }) }, name);
  }
});

test("a configured workflow_sha pin is enforced", async () => {
  const pinned = createHarness({ env: { ALLOWED_WORKFLOW_SHA: "b".repeat(40) } });
  assert.equal((await pinned.send({ claims: claimsAt() })).status, 201);
  await assertRejected(pinned, { claims: claimsAt({ workflow_sha: "c".repeat(40) }) }, "pin");
  await assertRejected(pinned, { claims: claimsAt({ workflow_sha: undefined }) }, "missing pin");
});

test("clock skew tolerance applies to iat and nbf but never to exp", async () => {
  const h = createHarness({ env: { CLOCK_SKEW_SECONDS: "10" } });
  assert.equal((await h.send({ claims: claimsAt({ iat: NOW_S + 5, nbf: NOW_S + 5 }) })).status, 201);
  await assertRejected(h, { claims: claimsAt({ nbf: NOW_S + 11 }) }, "nbf beyond skew");
  await assertRejected(h, { claims: claimsAt({ exp: NOW_S - 1 }) }, "expired within skew");
});

test("only RS256 with a pinned kid and a valid signature is accepted", async () => {
  const issuer = createIssuer();
  const h = createHarness({ issuer });
  const claims = claimsAt();
  const good = issuer.mint(claims);
  const [header, payload, signature] = good.split(".");

  const cases = {
    "alg none": issuer.mint(claims, { header: { alg: "none", kid: "key-1" }, signature: "" }),
    "alg HS256": issuer.mint(claims, { header: { alg: "HS256", kid: "key-1" } }),
    "alg RS384": issuer.mint(claims, { header: { alg: "RS384", kid: "key-1" } }),
    "alg PS256": issuer.mint(claims, { header: { alg: "PS256", kid: "key-1" } }),
    "missing alg": issuer.mint(claims, { header: { kid: "key-1" } }),
    "missing kid": issuer.mint(claims, { header: { alg: "RS256" } }),
    "unknown kid": issuer.mint(claims, { header: { alg: "RS256", kid: "rotated" } }),
    "extra header jku": issuer.mint(claims, {
      header: { alg: "RS256", kid: "key-1", jku: "https://evil.example/jwks" },
    }),
    "wrong typ": issuer.mint(claims, { header: { alg: "RS256", kid: "key-1", typ: "JWE" } }),
    "tampered signature": `${header}.${payload}.${signature.slice(0, -4)}AAAA`,
    "tampered payload": `${header}.${base64Url(JSON.stringify({ ...claims, run_id: "999" }))}.${signature}`,
    "signed by another key": createIssuer().mint(claims),
    "empty signature": `${header}.${payload}.`,
    "two segments": `${header}.${payload}`,
    "four segments": `${good}.extra`,
    "non-base64url": `${header}.${payload}.***`,
    "non-canonical base64url": `${header}.${payload}.${signature}A`,
    "not a token": "garbage",
  };
  for (const [label, token] of Object.entries(cases)) {
    await assertRejected(h, { token }, label);
  }
});

test("payloads with duplicate members, constants or lone surrogates are refused", async () => {
  const issuer = createIssuer();
  const h = createHarness({ issuer });
  const claims = claimsAt();
  const json = JSON.stringify(claims);
  const payloads = {
    "duplicate ref": `${json.slice(0, -1)},"ref":"refs/heads/main"}`,
    "duplicate repository": `{"repository":"evil/evil",${json.slice(1)}`,
    "NaN member": `${json.slice(0, -1)},"extra":NaN}`,
    "lone surrogate": `${json.slice(0, -1)},"extra":"\\ud800"}`,
    "trailing data": `${json} {}`,
    array: "[]",
  };
  for (const [label, rawPayload] of Object.entries(payloads)) {
    await assertRejected(h, { token: issuer.mint(null, { rawPayload }) }, label);
  }
});

test("a weak RSA key published in the JWKS is never trusted", async () => {
  const weak = createIssuer({ modulusLength: 1024 });
  const h = createHarness({ issuer: weak });
  await assertRejected(h, { claims: claimsAt() }, "1024-bit key");
});

test("duplicate or non-RSA keys for the requested kid are ignored", async () => {
  const issuer = createIssuer();
  const clone = { ...createIssuer().jwk, kid: issuer.kid };
  const h = createHarness({ issuer, jwks: { keys: [issuer.jwk, clone] } });
  await assertRejected(h, { claims: claimsAt() }, "ambiguous kid");

  const ec = createHarness({
    issuer,
    jwks: { keys: [{ kty: "EC", crv: "P-256", x: "x", y: "y", kid: issuer.kid }] },
  });
  await assertRejected(ec, { claims: claimsAt() }, "EC key");
});

test("missing or malformed Authorization is refused", async () => {
  const h = createHarness();
  const token = h.issuer.mint(claimsAt());
  await assertRejected(h, { token: null }, "no header");
  await assertRejected(h, { authorization: `Basic ${token}` }, "basic");
  await assertRejected(h, { authorization: token }, "no scheme");
  await assertRejected(h, { authorization: `Bearer  ${token}` }, "double space");
  await assertRejected(h, { authorization: `Bearer ${"a".repeat(20000)}` }, "oversized");
});

test("authentication runs before body-dependent validation", async () => {
  const h = createHarness();
  const result = await h.send({
    claims: claimsAt({ ref: "refs/heads/dev" }),
    contentLength: null,
    digest: null,
  });
  assert.equal(result.status, 401);
});

test("JWKS fetch failure fails closed with 503", async () => {
  const h = createHarness({
    deps: {
      fetchJwks: async () => {
        throw new Error("network down");
      },
    },
  });
  const result = await h.send({});
  assert.equal(result.status, 503);
  assert.equal(result.json.error.code, "jwks_unavailable");
  assert.equal(h.bucket.calls.length, 0);
  assert.equal(h.replay.consumedCount(), 0);
});

test("key rotation is picked up once and unknown kids cannot force a refetch storm", async () => {
  const oldKey = createIssuer({ kid: "old" });
  const newKey = createIssuer({ kid: "new" });
  let published = { keys: [oldKey.jwk] };
  let clock = 1_000_000_000_000;
  const h = createHarness({
    issuer: oldKey,
    deps: {
      now: () => clock,
      fetchJwks: async () => Buffer.from(JSON.stringify(published)),
    },
  });
  const nowS = Math.floor(clock / 1000);
  const at = (overrides) => claimsAt(overrides, nowS);

  assert.equal((await h.send({ token: oldKey.mint(at()) })).status, 201);

  published = { keys: [oldKey.jwk, newKey.jwk] };
  const tooSoon = await h.send({ token: newKey.mint(at()), claims: null });
  assert.equal(tooSoon.status, 401);

  clock += 61_000;
  const later = Math.floor(clock / 1000);
  assert.equal(
    (await h.send({ token: newKey.mint(claimsAt({ run_id: "457" }, later)) })).status,
    201,
  );

  published = { keys: [newKey.jwk] };
  clock += 11 * 60_000;
  const afterRevocation = Math.floor(clock / 1000);
  const revoked = await h.send({
    token: oldKey.mint(claimsAt({ run_id: "458" }, afterRevocation)),
  });
  assert.equal(revoked.status, 401);
});
