import { toHex } from "./base64url.js";
import { parseConfig } from "./config.js";
import { RelayError } from "./errors.js";
import { JwksCache, JwksUnavailableError } from "./jwks.js";
import { archiveKey, authenticatedMetadata, buildReceipt, receiptKey } from "./keys.js";
import { meterBody } from "./meter.js";
import { verifyGithubOidc } from "./oidc.js";
import { parseStrictJson } from "./strict-json.js";
import {
  createWorkerDigest,
  createWorkerFixedLengthStream,
  fetchGithubJwks,
} from "./platform.js";
import { TAR_RECORD_BYTES } from "./config.js";

const ROUTE = "/v1/candidates";
const INSERT_ONLY = Object.freeze({ etagDoesNotMatch: "*" });
const REPLAY_RETENTION_MARGIN_SECONDS = 60;
const BEARER = /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const POSITIVE_DECIMAL = /^[1-9][0-9]*$/;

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

function classifyArchiveFailure(metering, claimedSha256, cause) {
  if (metering.failure === "limit") {
    return new RelayError(413, "payload_too_large", "The archive exceeds the size limit.");
  }
  if (metering.failure === "length") {
    return new RelayError(400, "length_mismatch", "The body does not match Content-Length.");
  }
  if (metering.complete && metering.sha256 !== claimedSha256) {
    return new RelayError(400, "digest_mismatch", "X-Archive-Sha256 does not match the body.");
  }
  return new RelayError(503, "storage_unavailable", "The relay is temporarily unavailable.", {
    reason: `archive write failure: ${cause?.message}`,
  });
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
  const jwks = new JwksCache({ fetchJwks: platform.fetchJwks, now: platform.now });

  async function rollbackArchive(bucket, key, context) {
    try {
      await bucket.delete(key);
    } catch (cause) {
      platform.log({
        level: "error",
        event: "archive_rollback_failed",
        ...context,
        detail: String(cause?.message),
      });
    }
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
      throw classifyArchiveFailure(metering.result, claimedSha256, cause);
    }
    if (stored === null) {
      throw new RelayError(409, "object_exists", "The candidate object already exists.");
    }

    const measured = metering.result;
    if (!measured.complete || measured.bytes !== length || measured.sha256 !== claimedSha256) {
      await rollbackArchive(bucket, archive, context);
      throw new RelayError(500, "internal_error", "The relay failed.", {
        reason: "stored archive does not match measured bytes",
      });
    }

    const receiptBody = buildReceipt(identity, {
      archiveSha256: measured.sha256,
      archiveSize: measured.bytes,
      receivedAt: Math.floor(platform.now() / 1000),
    });
    let written;
    try {
      written = await bucket.put(
        receipt,
        receiptBody,
        {
          onlyIf: INSERT_ONLY,
          customMetadata: metadata,
          httpMetadata: { contentType: "application/json" },
        },
      );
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
        await rollbackArchive(bucket, archive, context);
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
    return json(201, {
      archive_key: archive,
      receipt_key: receipt,
      archive_sha256: measured.sha256,
      archive_size: measured.bytes,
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
    const url = new URL(request.url);
    if (url.pathname !== ROUTE || url.search !== "") {
      throw new RelayError(404, "not_found", "Not found.");
    }
    if (request.method !== "PUT") {
      throw new RelayError(405, "method_not_allowed", "Only PUT is allowed.", {
        headers: { allow: "PUT" },
      });
    }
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
