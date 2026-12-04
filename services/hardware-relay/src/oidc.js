import { decodeBase64Url } from "./base64url.js";
import { ISSUER, REQUIRED_REF, isCanonicalGithubId } from "./config.js";
import { RelayError } from "./errors.js";
import { parseStrictJson } from "./strict-json.js";

const MAX_TOKEN_CHARS = 16384;
const MAX_LIFETIME_SECONDS = 600;
const SHA1 = /^[0-9a-f]{40}$/;
const PRINTABLE = /^[\x21-\x7e]+$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function reject(reason) {
  return new RelayError(401, "invalid_token", "The bearer token was not accepted.", {
    headers: { "www-authenticate": "Bearer" },
    reason,
  });
}

function parseSegment(segment, reason) {
  try {
    const value = parseStrictJson(decoder.decode(decodeBase64Url(segment)));
    if (typeof value !== "object" || value === null || Array.isArray(value)) throw new SyntaxError();
    return value;
  } catch {
    throw reject(reason);
  }
}

function isUnixSeconds(value) {
  return Number.isSafeInteger(value) && value > 0;
}

export async function verifyGithubOidc(token, { config, jwks, nowSeconds }) {
  if (typeof token !== "string" || token.length === 0 || token.length > MAX_TOKEN_CHARS) {
    throw reject("token size");
  }
  const segments = token.split(".");
  if (segments.length !== 3 || segments.some((segment) => segment.length === 0)) {
    throw reject("token shape");
  }
  const header = parseSegment(segments[0], "header encoding");
  const claims = parseSegment(segments[1], "payload encoding");

  if (!Object.keys(header).every((name) => ["alg", "kid", "typ", "x5t"].includes(name))) {
    throw reject("unexpected header member");
  }
  if (header.alg !== "RS256") throw reject("algorithm");
  if (header.typ !== undefined && header.typ !== "JWT") throw reject("typ");
  if (Object.hasOwn(header, "x5t")) {
    try {
      if (typeof header.x5t !== "string" || header.x5t.length === 0 ||
          decodeBase64Url(header.x5t).length === 0) throw new SyntaxError();
    } catch {
      throw reject("x5t");
    }
  }
  if (typeof header.kid !== "string" || header.kid.length === 0 || header.kid.length > 128 || !PRINTABLE.test(header.kid)) {
    throw reject("kid");
  }

  const key = await jwks.getKey(header.kid);
  if (key === null) throw reject("unknown kid");

  let signatureValid = false;
  try {
    signatureValid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      decodeBase64Url(segments[2]),
      encoder.encode(`${segments[0]}.${segments[1]}`),
    );
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) throw reject("signature");

  const exact = {
    iss: ISSUER,
    aud: config.audience,
    sub: config.subject,
    repository: config.repository,
    repository_id: config.repositoryId,
    ref: REQUIRED_REF,
    event_name: config.event,
    workflow_ref: config.workflowRef,
  };
  for (const [name, expected] of Object.entries(exact)) {
    if (typeof claims[name] !== "string" || claims[name] !== expected) throw reject(`claim ${name}`);
  }
  if (config.workflowSha !== undefined && claims.workflow_sha !== config.workflowSha) {
    throw reject("claim workflow_sha");
  }
  if (typeof claims.sha !== "string" || !SHA1.test(claims.sha)) throw reject("claim sha");
  const hasJobRef = Object.hasOwn(claims, "job_workflow_ref");
  const hasJobSha = Object.hasOwn(claims, "job_workflow_sha");
  if (hasJobRef !== hasJobSha) throw reject("incomplete job workflow claims");
  if (hasJobRef && (claims.job_workflow_ref !== claims.workflow_ref ||
                    claims.job_workflow_sha !== claims.sha)) {
    throw reject("job workflow identity mismatch");
  }
  if (!isCanonicalGithubId(claims.run_id)) throw reject("claim run_id");
  if (!isCanonicalGithubId(claims.run_attempt)) throw reject("claim run_attempt");
  if (typeof claims.jti !== "string" || claims.jti.length > 256 || !PRINTABLE.test(claims.jti)) {
    throw reject("claim jti");
  }

  const { iat, nbf, exp } = claims;
  if (![iat, nbf, exp].every(isUnixSeconds)) throw reject("time claims");
  const skew = config.clockSkewSeconds;
  if (iat > nowSeconds + skew || nbf > nowSeconds + skew) throw reject("token not yet valid");
  if (nowSeconds >= exp) throw reject("token expired");
  if (iat > exp || nbf > exp || exp - iat > MAX_LIFETIME_SECONDS) throw reject("token lifetime");

  return Object.freeze({
    jti: claims.jti,
    expiresAt: exp,
    repository: claims.repository,
    repositoryId: claims.repository_id,
    workflowRef: claims.workflow_ref,
    ref: claims.ref,
    sha: claims.sha,
    runId: claims.run_id,
    runAttempt: claims.run_attempt,
  });
}
