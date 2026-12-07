import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

import { createRelay } from "../src/handler.js";
import { JtiReplayGuard } from "../src/replay-guard.js";

export const NOW_MS = Date.UTC(2026, 11, 4, 12, 0, 0);
export const NOW_S = NOW_MS / 1000;
export const RECORD = 10240;
export const ISSUER = "https://token.actions.githubusercontent.com";
export const ENDPOINT = "https://relay.example.test/v1/candidates";

export const TEST_ENV = Object.freeze({
  OIDC_AUDIENCE: "luminusos-hardware-relay",
  ALLOWED_REPOSITORY: "luminusOS/hardware-support",
  ALLOWED_REPOSITORY_ID: "123456789",
  ALLOWED_WORKFLOW: ".github/workflows/build-candidate.yml",
  ALLOWED_SUBJECT: "repo:luminusOS/hardware-support:ref:refs/heads/main",
  ALLOWED_EVENT: "workflow_dispatch",
  MAX_ARCHIVE_BYTES: String(4 * RECORD),
});

export const BASE_CLAIMS = Object.freeze({
  iss: ISSUER,
  aud: TEST_ENV.OIDC_AUDIENCE,
  sub: TEST_ENV.ALLOWED_SUBJECT,
  repository: TEST_ENV.ALLOWED_REPOSITORY,
  repository_id: TEST_ENV.ALLOWED_REPOSITORY_ID,
  ref: "refs/heads/main",
  event_name: TEST_ENV.ALLOWED_EVENT,
  workflow_ref:
    "luminusOS/hardware-support/.github/workflows/build-candidate.yml@refs/heads/main",
  workflow_sha: "b".repeat(40),
  sha: "a".repeat(40),
  run_id: "456",
  run_attempt: "2",
});

export function base64Url(input) {
  return Buffer.from(input).toString("base64url");
}

export function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function createIssuer({ kid = "key-1", modulusLength = 2048 } = {}) {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength });
  const jwk = { ...publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" };
  return {
    kid,
    jwk,
    privateKey,
    mint(claims, { header, rawPayload, key = privateKey, signature } = {}) {
      const headerPart = base64Url(JSON.stringify(header ?? { alg: "RS256", kid, typ: "JWT" }));
      const payloadPart = base64Url(rawPayload ?? JSON.stringify(claims));
      const input = `${headerPart}.${payloadPart}`;
      const signed = signature ?? sign("sha256", Buffer.from(input), key).toString("base64url");
      return `${input}.${signed}`;
    },
  };
}

export function claimsAt(overrides = {}, nowSeconds = NOW_S) {
  const claims = {
    ...BASE_CLAIMS,
    iat: nowSeconds - 1,
    nbf: nowSeconds - 1,
    exp: nowSeconds + 300,
    jti: `jti-${Math.random().toString(36).slice(2)}-${Math.random().toString(36).slice(2)}`,
    ...overrides,
  };
  for (const [name, value] of Object.entries(overrides)) {
    if (value === undefined) delete claims[name];
  }
  return claims;
}

export function archiveBytes(records = 1, fill = 7) {
  return Buffer.alloc(records * RECORD, fill);
}

function etagOf(bytes) {
  return createHash("md5").update(bytes).digest("hex");
}

async function readAll(value) {
  if (typeof value === "string") return Buffer.from(value);
  if (value instanceof ReadableStream) {
    const chunks = [];
    for await (const chunk of value) chunks.push(Buffer.from(chunk));
    return Buffer.concat(chunks);
  }
  return Buffer.from(value);
}

export function createFakeBucket() {
  const objects = new Map();
  const calls = [];
  const failures = [];
  const opFailures = [];
  const uploads = new Map();
  const aborted = [];
  const holds = [];
  let uploadCounter = 0;
  let corruptNextComplete = false;

  function failOnce(op, key = "") {
    const index = opFailures.findIndex((entry) => entry.op === op && key.endsWith(entry.matcher));
    if (index < 0) return;
    const [{ error }] = opFailures.splice(index, 1);
    throw error;
  }

  function multipartHandle(key, uploadId) {
    return {
      key,
      uploadId,
      async uploadPart(partNumber, value) {
        calls.push({ op: "uploadPart", key, uploadId, partNumber });
        const upload = uploads.get(uploadId);
        if (!upload || upload.key !== key) throw new Error("uploadPart: upload does not exist");
        const hold = holds.shift();
        if (hold) {
          hold.started();
          await hold.gate;
        }
        if (value instanceof ReadableStream) {
          try {
            failOnce("uploadPart", key);
          } catch (error) {
            value.cancel(error).catch(() => {});
            throw error;
          }
        }
        const bytes = await readAll(value);
        const etag = `${etagOf(bytes)}-${uploadId}-${partNumber}-${upload.parts.size}`;
        upload.parts.set(partNumber, { bytes, etag });
        return { partNumber, etag };
      },
      async complete(parts) {
        calls.push({ op: "complete", key, uploadId, parts });
        const upload = uploads.get(uploadId);
        if (!upload || upload.key !== key) throw new Error("complete: upload does not exist");
        failOnce("complete", key);
        const chunks = parts.map(({ partNumber, etag }) => {
          const part = upload.parts.get(partNumber);
          if (!part || part.etag !== etag) throw new Error("complete: part etag mismatch");
          return part.bytes;
        });
        const bytes = Buffer.concat(chunks);
        if (corruptNextComplete) {
          corruptNextComplete = false;
          bytes[0] ^= 0xff;
        }
        objects.set(key, {
          key,
          bytes,
          etag: `${etagOf(bytes)}-${parts.length}`,
          size: bytes.length,
          customMetadata: upload.options.customMetadata,
          httpMetadata: upload.options.httpMetadata,
        });
        uploads.delete(uploadId);
        return objects.get(key);
      },
      async abort() {
        calls.push({ op: "abort", key, uploadId });
        failOnce("abort", key);
        uploads.delete(uploadId);
        aborted.push(uploadId);
      },
    };
  }

  return {
    objects,
    calls,
    uploads,
    aborted,
    failNextPut(matcher, error = new Error("injected R2 failure")) {
      failures.push({ matcher, error });
    },
    failNext(op, matcher = "", error = new Error("injected R2 failure")) {
      opFailures.push({ op, matcher, error });
    },
    corruptNextComplete() {
      corruptNextComplete = true;
    },
    holdNextUploadPart() {
      let release;
      let started;
      const startedPromise = new Promise((resolve) => (started = resolve));
      const gate = new Promise((resolve) => (release = resolve));
      holds.push({ gate, started });
      return { release, started: startedPromise };
    },
    async put(key, value, options = {}) {
      calls.push({ op: "put", key, options });
      const index = failures.findIndex((entry) => key.endsWith(entry.matcher));
      if (index >= 0) {
        const [{ error }] = failures.splice(index, 1);
        if (value instanceof ReadableStream) await value.cancel(error).catch(() => {});
        throw error;
      }
      const bytes = await readAll(value);
      if (options.sha256 !== undefined && sha256Hex(bytes) !== options.sha256) {
        throw new Error("put: The SHA-256 checksum you specified did not match what we received.");
      }
      if (options.onlyIf?.etagDoesNotMatch === "*" && objects.has(key)) return null;
      const stored = {
        key,
        bytes,
        etag: etagOf(bytes),
        size: bytes.length,
        customMetadata: options.customMetadata,
        httpMetadata: options.httpMetadata,
      };
      objects.set(key, stored);
      return { key, size: bytes.length, etag: stored.etag };
    },
    async delete(key) {
      calls.push({ op: "delete", key });
      failOnce("delete", key);
      objects.delete(key);
    },
    async head(key) {
      calls.push({ op: "head", key });
      failOnce("head", key);
      return objects.get(key) ?? null;
    },
    async get(key) {
      calls.push({ op: "get", key });
      failOnce("get", key);
      const object = objects.get(key);
      return object
        ? { ...object, body: new Response(object.bytes).body, text: async () => object.bytes.toString() }
        : null;
    },
    async createMultipartUpload(key, options = {}) {
      calls.push({ op: "createMultipartUpload", key, options });
      failOnce("createMultipartUpload", key);
      const uploadId = `upload-${++uploadCounter}`;
      uploads.set(uploadId, { key, options, parts: new Map() });
      return multipartHandle(key, uploadId);
    },
    resumeMultipartUpload(key, uploadId) {
      return multipartHandle(key, uploadId);
    },
  };
}

export function createFakeDurableObjectState(db = new DatabaseSync(":memory:")) {
  let alarm = null;
  const alarmHistory = [];
  const sql = {
    exec(query, ...bindings) {
      const statement = db.prepare(query);
      const rows =
        statement.columns().length > 0 ? statement.all(...bindings) : (statement.run(...bindings), []);
      return {
        toArray: () => rows,
        one() {
          if (rows.length !== 1) throw new Error("expected exactly one row");
          return rows[0];
        },
        [Symbol.iterator]: () => rows[Symbol.iterator](),
      };
    },
  };
  return {
    db,
    alarmHistory,
    blockConcurrencyWhile: async (callback) => callback(),
    storage: {
      sql,
      getAlarm: async () => alarm,
      setAlarm: async (time) => {
        alarm = time;
        alarmHistory.push(time);
      },
      deleteAlarm: async () => {
        alarm = null;
      },
    },
  };
}

const GUARD_METHODS = [
  "consume",
  "beginSingleAttempt",
  "finishSingleAttempt",
  "initMultipartSession",
  "beginMultipartPart",
  "commitMultipartPart",
  "releaseMultipartPart",
  "beginMultipartComplete",
  "scheduleMultipartAbort",
  "finishMultipartSession",
];

export function createFakeReplayNamespace({ nowSeconds = () => NOW_S, failWith = null, bucket = null } = {}) {
  const guards = new Map();
  const names = [];
  const getGuard = (name) => {
    if (!guards.has(name)) {
      const state = createFakeDurableObjectState();
      const guard = new JtiReplayGuard(state, { RELAY_BUCKET: bucket });
      guard.currentTimeSeconds = nowSeconds;
      guards.set(name, { guard, state });
    }
    return guards.get(name);
  };
  return {
    guards,
    names,
    getGuard,
    getByName(name) {
      names.push(name);
      return Object.fromEntries(
        GUARD_METHODS.map((method) => [
          method,
          async (...args) => {
            await Promise.resolve();
            if (failWith) throw failWith;
            return getGuard(name).guard[method](...args);
          },
        ]),
      );
    },
    consumedCount() {
      let total = 0;
      for (const { state } of guards.values()) {
        total += state.db.prepare("SELECT COUNT(*) AS n FROM consumed_jti").get().n;
      }
      return total;
    },
  };
}

export function createHarness({ env = {}, deps = {}, issuer = createIssuer(), jwks } = {}) {
  const bucket = createFakeBucket();
  const clock = deps.now ?? (() => NOW_MS);
  const replay = createFakeReplayNamespace({
    nowSeconds: () => Math.floor(clock() / 1000),
    bucket,
  });
  const logs = [];
  const jwksFetches = [];
  const fullEnv = {
    ...TEST_ENV,
    ...env,
    RELAY_BUCKET: bucket,
    JTI_REPLAY_GUARD: replay,
  };
  const relay = createRelay({
    now: () => NOW_MS,
    fetchJwks: async () => {
      jwksFetches.push(1);
      return Buffer.from(JSON.stringify(jwks ?? { keys: [issuer.jwk] }));
    },
    createDigest: () => {
      const hash = createHash("sha256");
      return {
        async update(chunk) {
          hash.update(chunk);
        },
        async finalize() {
          return hash.digest("hex");
        },
      };
    },
    createFixedLengthStream: (length) => {
      let total = 0;
      return new TransformStream({
        transform(chunk, controller) {
          total += chunk.byteLength;
          if (total > length) throw new TypeError("FixedLengthStream length exceeded");
          controller.enqueue(chunk);
        },
        flush() {
          if (total !== length) throw new TypeError("FixedLengthStream length mismatch");
        },
      });
    },
    log: (entry) => logs.push(entry),
    ...deps,
  });

  async function send({
    method = "PUT",
    url = ENDPOINT,
    token,
    claims,
    body = archiveBytes(),
    headers = {},
    digest,
    contentLength,
    stream = false,
    authorization,
  } = {}) {
    const resolvedToken = token === undefined ? issuer.mint(claims ?? claimsAt()) : token;
    const requestHeaders = new Headers(headers);
    if (authorization !== undefined) requestHeaders.set("authorization", authorization);
    else if (resolvedToken !== null) requestHeaders.set("authorization", `Bearer ${resolvedToken}`);
    const payload = body;
    if (digest !== null && !requestHeaders.has("x-archive-sha256")) {
      requestHeaders.set(
        "x-archive-sha256",
        digest ?? (Buffer.isBuffer(payload) ? sha256Hex(payload) : "0".repeat(64)),
      );
    }
    if (contentLength !== null && !requestHeaders.has("content-length")) {
      const length = contentLength ?? (Buffer.isBuffer(payload) ? payload.length : undefined);
      if (length !== undefined) requestHeaders.set("content-length", String(length));
    }
    const init = { method, headers: requestHeaders };
    if (method !== "GET" && method !== "HEAD" && payload !== null) {
      init.body = payload;
      if (stream || payload instanceof ReadableStream) init.duplex = "half";
    }
    const response = await relay.fetch(new Request(url, init), fullEnv, {
      waitUntil() {},
    });
    const text = await response.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { response, status: response.status, text, json };
  }

  return { relay, env: fullEnv, bucket, replay, issuer, logs, jwksFetches, send };
}
