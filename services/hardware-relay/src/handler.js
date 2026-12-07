import { toHex } from "./base64url.js";
import { parseConfig } from "./config.js";
import { RelayError } from "./errors.js";
import { JwksCache, JwksUnavailableError } from "./jwks.js";
import { archiveKey, authenticatedMetadata, buildReceipt, receiptKey } from "./keys.js";
import { parseMultipartInit } from "./multipart.js";
import { meterBody } from "./meter.js";
import { verifyGithubOidc } from "./oidc.js";
import { parseStrictJson } from "./strict-json.js";
import {
  createWorkerDigest,
  createWorkerFixedLengthStream,
  digestWorkerStream,
  fetchGithubJwks,
} from "./platform.js";
import { MULTIPART_SESSION_TTL_SECONDS, TAR_RECORD_BYTES } from "./config.js";

const ROUTE = "/v1/candidates";
const INSERT_ONLY = Object.freeze({ etagDoesNotMatch: "*" });
const REPLAY_RETENTION_MARGIN_SECONDS = 60;
const BEARER = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const POSITIVE_DECIMAL = /^[1-9][0-9]*$/;
const MAX_INIT_BODY_BYTES = 1024;
const MULTIPART_ROUTE = `${ROUTE}/multipart`;
const UPLOAD_ID = /^[A-Za-z0-9._~+=-]{1,512}$/;
const PART_ROUTE = /^\/v1\/candidates\/multipart\/([^/]+)\/parts\/([1-9][0-9]{0,3})$/;
const COMPLETE_ROUTE = /^\/v1\/candidates\/multipart\/([^/]+)\/complete$/;

const RESPONSE_HEADERS = Object.freeze({
  "cache-control": "no-store",
  "content-type": "application/json; charset=utf-8",
  "x-content-type-options": "nosniff",
});

function json(status, body, headers = {}) {
  return new Response(`${JSON.stringify(body)}\n`, {
    status,
    headers: { ...RESPONSE_HEADERS, ...headers },
  });
}

function errorResponse(error) {
  return json(error.status, { error: { code: error.code, message: error.message } }, error.headers);
}

function defaultLog(entry) {
  console.log(JSON.stringify(entry));
}

async function sha256Hex(text) {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

function authenticateHeader(request) {
  const match = BEARER.exec(request.headers.get("authorization") ?? "");
  if (match === null) {
    throw new RelayError(401, "invalid_token", "The bearer token was not accepted.", {
      headers: { "www-authenticate": "Bearer" },
      reason: "missing or malformed authorization",
    });
  }
  return match[1];
}

function validateUpload(request, config) {
  const encoding = request.headers.get("content-encoding");
  if (encoding !== null && encoding.trim().toLowerCase() !== "identity") {
    throw new RelayError(415, "unsupported_encoding", "Content-Encoding is not supported.");
  }
  const declared = request.headers.get("content-length");
  if (declared === null) {
    throw new RelayError(411, "length_required", "Content-Length is required.");
  }
  if (!POSITIVE_DECIMAL.test(declared) || !Number.isSafeInteger(Number(declared))) {
    throw new RelayError(400, "invalid_length", "Content-Length is invalid.");
  }
  const length = Number(declared);
  if (length > config.maxArchiveBytes) {
    throw new RelayError(413, "payload_too_large", "The archive exceeds the size limit.");
  }
  if (length % TAR_RECORD_BYTES !== 0) {
    throw new RelayError(400, "invalid_length", "Content-Length is invalid.");
  }
  const claimedSha256 = request.headers.get("x-archive-sha256");
  if (claimedSha256 === null || !SHA256_HEX.test(claimedSha256)) {
    throw new RelayError(400, "invalid_digest_header", "X-Archive-Sha256 must be lowercase hex SHA-256.");
  }
  if (request.body === null) {
    throw new RelayError(400, "missing_body", "A request body is required.");
  }
  return { length, claimedSha256 };
}

async function consumeJti(env, identity) {
  const hash = await sha256Hex(identity.jti);
  let outcome;
  try {
    outcome = await env.JTI_REPLAY_GUARD.getByName(`jti-shard-${hash[0]}`).consume(
      hash,
      identity.expiresAt + REPLAY_RETENTION_MARGIN_SECONDS,
    );
  } catch (cause) {
    throw new RelayError(503, "replay_guard_unavailable", "The relay is temporarily unavailable.", {
      reason: `replay guard failure: ${cause?.message}`,
    });
  }
  if (outcome === "replay") {
    throw new RelayError(409, "token_replayed", "The token was already used.");
  }
  if (outcome !== "consumed") {
    throw new RelayError(503, "replay_guard_unavailable", "The relay is temporarily unavailable.", {
      reason: "unexpected replay guard outcome",
    });
  }
}

function classifyBodyFailure(metering, claimedSha256, cause, header = "X-Archive-Sha256") {
  if (metering.failure === "limit") {
    return new RelayError(413, "payload_too_large", "The archive exceeds the size limit.");
  }
  if (metering.failure === "length") {
    return new RelayError(400, "length_mismatch", "The body does not match Content-Length.");
  }
  if (metering.complete && metering.sha256 !== claimedSha256) {
    return new RelayError(400, "digest_mismatch", `${header} does not match the body.`);
  }
  return new RelayError(503, "storage_unavailable", "The relay is temporarily unavailable.", {
    reason: `body write failure: ${cause?.message}`,
  });
}

function validatePart(request, config) {
  const encoding = request.headers.get("content-encoding");
  if (encoding !== null && encoding.trim().toLowerCase() !== "identity") {
    throw new RelayError(415, "unsupported_encoding", "Content-Encoding is not supported.");
  }
  const declared = request.headers.get("content-length");
  if (declared === null) {
    throw new RelayError(411, "length_required", "Content-Length is required.");
  }
  if (!POSITIVE_DECIMAL.test(declared) || !Number.isSafeInteger(Number(declared))) {
    throw new RelayError(400, "invalid_length", "Content-Length is invalid.");
  }
  const length = Number(declared);
  if (length > config.maxPartBytes) {
    throw new RelayError(413, "payload_too_large", "The part exceeds the size limit.");
  }
  const claimedSha256 = request.headers.get("x-part-sha256");
  if (claimedSha256 === null || !SHA256_HEX.test(claimedSha256)) {
    throw new RelayError(400, "invalid_digest_header", "X-Part-Sha256 must be lowercase hex SHA-256.");
  }
  if (request.body === null) {
    throw new RelayError(400, "missing_body", "A request body is required.");
  }
  return { length, claimedSha256 };
}

async function readInitBody(request) {
  const declared = request.headers.get("content-length");
  if (declared === null) {
    throw new RelayError(411, "length_required", "Content-Length is required.");
  }
  if (!POSITIVE_DECIMAL.test(declared) || Number(declared) > MAX_INIT_BODY_BYTES) {
    throw new RelayError(400, "invalid_multipart_init", "The multipart request is invalid.");
  }
  if (request.body === null) {
    throw new RelayError(400, "missing_body", "A request body is required.");
  }
  const text = await request.text();
  if (new TextEncoder().encode(text).length > MAX_INIT_BODY_BYTES) {
    throw new RelayError(400, "invalid_multipart_init", "The multipart request is invalid.");
  }
  return text;
}

function attemptGuardFor(env, identity) {
  return env.JTI_REPLAY_GUARD.getByName(
    `attempt-${identity.repositoryId}-${identity.runId}-${identity.runAttempt}`,
  );
}

async function guardCall(operation) {
  try {
    return await operation();
  } catch (cause) {
    throw new RelayError(503, "replay_guard_unavailable", "The relay is temporarily unavailable.", {
      reason: `attempt guard failure: ${cause?.message}`,
    });
  }
}

function rejectSession(outcome) {
  if (outcome === "object_exists") {
    throw new RelayError(409, "object_exists", "The candidate object already exists.");
  }
  if (outcome === "invalid_session") {
    throw new RelayError(404, "upload_not_found", "The upload session was not found.");
  }
  if (outcome === "part_exists") {
    throw new RelayError(409, "part_exists", "The part is already reserved or uploaded.");
  }
  if (outcome === "incomplete") {
    throw new RelayError(409, "parts_missing", "The upload does not have all parts.");
  }
  if (outcome === "invalid_part_number") {
    throw new RelayError(400, "invalid_part_number", "The part number is invalid.");
  }
  if (outcome === "invalid_length" || outcome === "invalid_part") {
    throw new RelayError(400, "length_mismatch", "The part does not have the expected length.");
  }
  throw new RelayError(503, "replay_guard_unavailable", "The relay is temporarily unavailable.", {
    reason: "unexpected attempt guard outcome",
  });
}

function matchRoute(url) {
  if (url.search !== "") return null;
  if (url.pathname === ROUTE) return { name: "upload", method: "PUT" };
  if (url.pathname === `${MULTIPART_ROUTE}/init`) return { name: "init", method: "POST" };
  const part = PART_ROUTE.exec(url.pathname);
  const complete = part === null ? COMPLETE_ROUTE.exec(url.pathname) : null;
  const match = part ?? complete;
  if (match === null) return null;
  let uploadId;
  try {
    uploadId = decodeURIComponent(match[1]);
  } catch {
    return null;
  }
  if (!UPLOAD_ID.test(uploadId)) return null;
  if (part !== null) {
    return { name: "part", method: "PUT", uploadId, partNumber: Number(part[2]) };
  }
  return { name: "complete", method: "POST", uploadId };
}

export function createRelay(overrides = {}) {
  const platform = {
    now: () => Date.now(),
    fetchJwks: fetchGithubJwks,
    createDigest: createWorkerDigest,
    createFixedLengthStream: createWorkerFixedLengthStream,
    log: defaultLog,
    ...overrides,
  };
  platform.digestStream = overrides.digestStream ?? (overrides.createDigest
    ? async (body, { signal } = {}) => {
      const digest = platform.createDigest();
      await body.pipeTo(new WritableStream({
        write: (chunk) => digest.update(chunk),
      }), signal ? { signal } : undefined);
      return digest.finalize();
    }
    : digestWorkerStream);
  const jwks = new JwksCache({ fetchJwks: platform.fetchJwks, now: platform.now });

  async function rollbackArchive(bucket, key, context) {
    try {
      await bucket.delete(key);
      return true;
    } catch (cause) {
      platform.log({
        level: "error",
        ...context,
        event: "archive_rollback_failed",
        detail: String(cause?.message),
      });
      return false;
    }
  }

  async function settle(operation, context, event) {
    try {
      await operation();
    } catch (cause) {
      platform.log({ level: "error", ...context, event, detail: String(cause?.message) });
    }
  }

  async function writeReceipt({ bucket, archive, receipt, receiptBody, metadata, context, onRolledBack }) {
    let written;
    try {
      written = await bucket.put(receipt, receiptBody, {
        onlyIf: INSERT_ONLY,
        customMetadata: metadata,
        httpMetadata: { contentType: "application/json" },
      });
    } catch (cause) {
      let existing;
      try {
        existing = await bucket.get(receipt);
      } catch {
        throw new RelayError(500, "receipt_reconciliation_failed", "The relay failed.", {
          reason: "receipt reconciliation read failed",
        });
      }
      if (existing === null) {
        if (await rollbackArchive(bucket, archive, context)) {
          await settle(onRolledBack, context, "attempt_release_failed");
        }
        throw new RelayError(502, "storage_unavailable", "The relay is temporarily unavailable.", {
          reason: "receipt write failed and receipt is absent",
        });
      }
      let receiptText;
      if (!Number.isSafeInteger(existing.size) || existing.size < 0 || existing.size > 16384) {
        throw new RelayError(409, "receipt_conflict", "The candidate receipt conflicts.", {
          reason: "receipt reconciliation size invalid",
        });
      }
      try {
        receiptText = await existing.text();
      } catch {
        throw new RelayError(500, "receipt_reconciliation_failed", "The relay failed.", {
          reason: "receipt reconciliation body read failed",
        });
      }
      let matches = false;
      try {
        const actual = parseStrictJson(receiptText);
        const expected = JSON.parse(receiptBody);
        matches = actual !== null && typeof actual === "object" && !Array.isArray(actual) &&
          Object.keys(actual).length === Object.keys(expected).length &&
          Object.entries(expected).every(([key, value]) => Object.hasOwn(actual, key) && actual[key] === value);
      } catch {
        matches = false;
      }
      if (!matches) {
        throw new RelayError(409, "receipt_conflict", "The candidate receipt conflicts.", {
          reason: "receipt reconciliation identity or content mismatch",
        });
      }
      context.outcome = "reconciled";
    }
    if (written === null) {
      throw new RelayError(409, "object_exists", "The candidate object already exists.", {
        reason: "receipt already exists; archive preserved",
      });
    }
    context.outcome ??= "stored";
  }

  async function upload(request, env, context) {
    const config = parseConfig(env);
    const identity = await authenticate(request, config);
    Object.assign(context, {
      repository_id: identity.repositoryId,
      run_id: identity.runId,
      run_attempt: identity.runAttempt,
    });
    const { length, claimedSha256 } = validateUpload(request, config);

    await consumeJti(env, identity);

    const bucket = env.RELAY_BUCKET;
    const archive = archiveKey(identity);
    const receipt = receiptKey(identity);
    const metadata = authenticatedMetadata(identity, claimedSha256);
    const attemptGuard = attemptGuardFor(env, identity);
    const reservation = await guardCall(() => attemptGuard.beginSingleAttempt({
      identity, archiveKey: archive, receiptKey: receipt,
    }));
    if (reservation !== "acquired") rejectSession(reservation);
    const release = () => attemptGuard.finishSingleAttempt({ identity, state: "aborted" });

    const metering = meterBody(request.body, {
      expectedLength: length,
      limit: config.maxArchiveBytes,
      digest: platform.createDigest(),
    });
    const body = metering.stream.pipeThrough(platform.createFixedLengthStream(length));

    let stored;
    try {
      stored = await bucket.put(archive, body, {
        onlyIf: INSERT_ONLY,
        sha256: claimedSha256,
        customMetadata: metadata,
        httpMetadata: { contentType: "application/x-tar" },
      });
    } catch (cause) {
      if (metering.result.failure ||
          (metering.result.complete && metering.result.sha256 !== claimedSha256)) {
        await settle(release, context, "attempt_release_failed");
      }
      throw classifyBodyFailure(metering.result, claimedSha256, cause);
    }
    if (stored === null) {
      throw new RelayError(409, "object_exists", "The candidate object already exists.");
    }

    const measured = metering.result;
    if (!measured.complete || measured.bytes !== length || measured.sha256 !== claimedSha256) {
      if (await rollbackArchive(bucket, archive, context)) {
        await settle(release, context, "attempt_release_failed");
      }
      throw new RelayError(500, "internal_error", "The relay failed.", {
        reason: "stored archive does not match measured bytes",
      });
    }

    const receiptBody = buildReceipt(identity, {
      archiveSha256: measured.sha256,
      archiveSize: measured.bytes,
      receivedAt: Math.floor(platform.now() / 1000),
    });
    await writeReceipt({ bucket, archive, receipt, receiptBody, metadata, context, onRolledBack: release });
    await settle(
      () => attemptGuard.finishSingleAttempt({ identity, state: "committed" }),
      context,
      "attempt_commit_failed",
    );
    return json(201, {
      archive_key: archive,
      receipt_key: receipt,
      archive_sha256: measured.sha256,
      archive_size: measured.bytes,
    });
  }

  async function initMultipart(request, env, context) {
    const config = parseConfig(env);
    const identity = await authenticate(request, config);
    Object.assign(context, {
      repository_id: identity.repositoryId,
      run_id: identity.runId,
      run_attempt: identity.runAttempt,
    });
    const init = parseMultipartInit(await readInitBody(request), config);

    await consumeJti(env, identity);

    const bucket = env.RELAY_BUCKET;
    const archive = archiveKey(identity);
    const receipt = receiptKey(identity);
    try {
      if ((await bucket.head(archive)) !== null || (await bucket.head(receipt)) !== null) {
        throw new RelayError(409, "object_exists", "The candidate object already exists.");
      }
    } catch (cause) {
      if (cause instanceof RelayError) throw cause;
      throw new RelayError(503, "storage_unavailable", "The relay is temporarily unavailable.", {
        reason: `existence check failure: ${cause?.message}`,
      });
    }
    let created;
    try {
      created = await bucket.createMultipartUpload(archive, {
        customMetadata: authenticatedMetadata(identity, init.archiveSha256),
        httpMetadata: { contentType: "application/x-tar" },
      });
    } catch (cause) {
      throw new RelayError(503, "storage_unavailable", "The relay is temporarily unavailable.", {
        reason: `multipart create failure: ${cause?.message}`,
      });
    }
    const abortCreated = () => settle(() => created.abort(), context, "multipart_abort_failed");
    let outcome;
    try {
      outcome = await attemptGuardFor(env, identity).initMultipartSession({
        identity,
        uploadId: created.uploadId,
        archiveKey: archive,
        receiptKey: receipt,
        archiveSha256: init.archiveSha256,
        totalBytes: init.totalBytes,
        partSize: init.partSize,
        partCount: init.partCount,
        expiresAt: Math.floor(platform.now() / 1000) + MULTIPART_SESSION_TTL_SECONDS,
      });
    } catch (cause) {
      await abortCreated();
      throw new RelayError(503, "replay_guard_unavailable", "The relay is temporarily unavailable.", {
        reason: `attempt guard failure: ${cause?.message}`,
      });
    }
    if (outcome !== "acquired") {
      await abortCreated();
      rejectSession(outcome);
    }
    context.outcome = "multipart_initialized";
    return json(201, {
      upload_id: created.uploadId,
      part_size: init.partSize,
      part_count: init.partCount,
      max_part_bytes: config.maxPartBytes,
    });
  }

  async function uploadPart(request, env, context, { uploadId, partNumber }) {
    const config = parseConfig(env);
    const identity = await authenticate(request, config);
    Object.assign(context, {
      repository_id: identity.repositoryId,
      run_id: identity.runId,
      run_attempt: identity.runAttempt,
      part_number: partNumber,
    });
    const { length, claimedSha256 } = validatePart(request, config);

    await consumeJti(env, identity);

    const attemptGuard = attemptGuardFor(env, identity);
    const reservation = await guardCall(() => attemptGuard.beginMultipartPart({
      uploadId, partNumber, byteLength: length, identity,
    }));
    if (typeof reservation === "string") rejectSession(reservation);
    const release = () => settle(
      () => attemptGuard.releaseMultipartPart({ uploadId, partNumber, identity }),
      context,
      "part_release_failed",
    );

    const [hashBranch, uploadBranch] = request.body.tee();
    const fixed = platform.createFixedLengthStream(length);
    const r2Cancel = Symbol("r2_cancel");
    const digestCancel = Symbol("digest_cancel");
    const abortDigest = new AbortController();
    const abortPipe = new AbortController();
    const cancelReadable = fixed.readable.cancel.bind(fixed.readable);
    const getReader = fixed.readable.getReader.bind(fixed.readable);
    let r2CancelledReadable = false;
    fixed.readable.cancel = (reason) => {
      r2CancelledReadable = true;
      abortDigest.abort();
      return cancelReadable(reason);
    };
    fixed.readable.getReader = (...args) => {
      const reader = getReader(...args);
      const cancel = reader.cancel.bind(reader);
      reader.cancel = (reason) => {
        r2CancelledReadable = true;
        abortDigest.abort();
        return cancel(reason);
      };
      return reader;
    };
    const pipePromise = uploadBranch.pipeTo(fixed.writable, { signal: abortPipe.signal });
    const digestPromise = platform.digestStream(hashBranch, { signal: abortDigest.signal }).catch((error) => {
      abortPipe.abort();
      hashBranch.cancel(digestCancel).catch(() => {});
      cancelReadable(digestCancel).catch(() => {});
      throw error;
    });
    const uploadPromise = Promise.resolve().then(() =>
      env.RELAY_BUCKET.resumeMultipartUpload(reservation.archiveKey, uploadId)
        .uploadPart(partNumber, fixed.readable),
    ).catch((error) => {
      cancelReadable(r2Cancel).catch(() => {});
      abortDigest.abort();
      throw error;
    });
    const [pipeRes, uploadRes, digestRes] = await Promise.allSettled([
      pipePromise, uploadPromise, digestPromise,
    ]);
    if (!r2CancelledReadable && pipeRes.status === "rejected" && pipeRes.reason !== r2Cancel &&
        (digestRes.status === "fulfilled" ||
          (uploadRes.status === "rejected" && pipeRes.reason === uploadRes.reason &&
            (digestRes.status !== "rejected" || digestRes.reason !== pipeRes.reason)))) {
      await release();
      throw new RelayError(400, "length_mismatch", "Content-Length does not match the body.");
    }
    if (pipeRes.status === "rejected" || uploadRes.status === "rejected" ||
        digestRes.status === "rejected") {
      await release();
      throw new RelayError(503, "storage_unavailable", "The relay is temporarily unavailable.");
    }
    if (digestRes.value !== claimedSha256) {
      await release();
      throw new RelayError(400, "digest_mismatch", "X-Part-Sha256 does not match the body.");
    }
    const outcome = await guardCall(() => attemptGuard.commitMultipartPart({
      uploadId, partNumber, etag: uploadRes.value?.etag, partSha256: digestRes.value, identity,
    }));
    if (outcome !== "committed") rejectSession(outcome);
    return json(201, {
      upload_id: uploadId,
      part_number: partNumber,
      part_sha256: digestRes.value,
      byte_length: length,
    });
  }

  async function completeMultipart(request, env, context, { uploadId }) {
    const config = parseConfig(env);
    const identity = await authenticate(request, config);
    Object.assign(context, {
      repository_id: identity.repositoryId,
      run_id: identity.runId,
      run_attempt: identity.runAttempt,
    });

    await consumeJti(env, identity);

    const bucket = env.RELAY_BUCKET;
    const attemptGuard = attemptGuardFor(env, identity);
    const begun = await guardCall(() => attemptGuard.beginMultipartComplete({ uploadId, identity }));
    if (typeof begun === "string") rejectSession(begun);
    const { session, parts } = begun;
    const archive = session.archive_key;
    const receipt = session.receipt_key;
    const finish = (state) => () => attemptGuard.finishMultipartSession({ uploadId, state });
    const unavailable = (reason) =>
      new RelayError(502, "storage_unavailable", "The relay is temporarily unavailable.", { reason });
    const multipart = bucket.resumeMultipartUpload(archive, uploadId);

    try {
      await multipart.complete(parts.map((part) => ({ partNumber: part.part_number, etag: part.etag })));
    } catch (cause) {
      let present;
      try {
        present = (await bucket.head(archive)) !== null;
      } catch {
        throw unavailable(`multipart complete failed and state is unknown: ${cause?.message}`);
      }
      if (present) {
        context.outcome = "complete_reconciled";
      } else {
        await guardCall(() => attemptGuard.scheduleMultipartAbort({ uploadId }));
        try {
          await multipart.abort();
        } catch (abortCause) {
          platform.log({
            level: "error", ...context, event: "multipart_abort_failed",
            detail: String(abortCause?.message),
          });
          throw unavailable(`multipart abort pending after complete failed: ${cause?.message}`);
        }
        await settle(finish("aborted"), context, "attempt_release_failed");
        throw unavailable(`multipart complete failed: ${cause?.message}`);
      }
    }

    const head = await bucket.head(archive).catch(() => undefined);
    if (head === undefined) {
      if (await rollbackArchive(bucket, archive, context)) {
        await settle(finish("aborted"), context, "attempt_release_failed");
      }
      throw unavailable("archive metadata unavailable");
    }
    if (head === null) {
      await settle(finish("aborted"), context, "attempt_release_failed");
      throw unavailable("archive is absent after complete");
    }
    if (!Number.isSafeInteger(head.size) || head.size !== session.total_bytes) {
      if (await rollbackArchive(bucket, archive, context)) {
        await settle(finish("aborted"), context, "attempt_release_failed");
      }
      throw new RelayError(400, "digest_mismatch", "archive_sha256 does not match the assembled archive.");
    }

    const receiptBody = buildReceipt(identity, {
      archiveSha256: session.archive_sha256,
      archiveSize: head.size,
      receivedAt: Math.floor(platform.now() / 1000),
    });
    await writeReceipt({
      bucket,
      archive,
      receipt,
      receiptBody,
      metadata: authenticatedMetadata(identity, session.archive_sha256),
      context,
      onRolledBack: finish("aborted"),
    });
    await settle(finish("committed"), context, "attempt_commit_failed");
    return json(201, {
      archive_key: archive,
      receipt_key: receipt,
      archive_sha256: session.archive_sha256,
      archive_size: head.size,
    });
  }

  async function authenticate(request, config) {
    const token = authenticateHeader(request);
    return verifyGithubOidc(token, {
      config,
      jwks,
      nowSeconds: Math.floor(platform.now() / 1000),
    });
  }

  async function route(request, env, context) {
    const matched = matchRoute(new URL(request.url));
    if (matched === null) {
      throw new RelayError(404, "not_found", "Not found.");
    }
    if (request.method !== matched.method) {
      throw new RelayError(405, "method_not_allowed", `Only ${matched.method} is allowed.`, {
        headers: { allow: matched.method },
      });
    }
    if (matched.name === "init") return initMultipart(request, env, context);
    if (matched.name === "part") return uploadPart(request, env, context, matched);
    if (matched.name === "complete") return completeMultipart(request, env, context, matched);
    return upload(request, env, context);
  }

  return {
    async fetch(request, env) {
      const context = { event: "request", method: request.method };
      let response;
      try {
        response = await route(request, env, context);
      } catch (error) {
        if (error instanceof JwksUnavailableError) {
          context.reason = error.message;
          response = errorResponse(
            new RelayError(503, "jwks_unavailable", "The relay is temporarily unavailable."),
          );
          context.code = "jwks_unavailable";
        } else if (error instanceof RelayError) {
          context.code = error.code;
          context.reason = error.reason;
          response = errorResponse(error);
        } else {
          context.code = "internal_error";
          context.reason = `${error?.name}: ${error?.message}`;
          response = errorResponse(new RelayError(500, "internal_error", "The relay failed."));
        }
      }
      platform.log({
        level: response.status >= 500 ? "error" : "info",
        ...context,
        status: response.status,
      });
      return response;
    },
  };
}
