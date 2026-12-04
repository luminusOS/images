import { RelayError } from "./errors.js";

export const ISSUER = "https://token.actions.githubusercontent.com";
export const JWKS_URL = `${ISSUER}/.well-known/jwks`;
export const REQUIRED_REF = "refs/heads/main";
export const TAR_RECORD_BYTES = 10240;
export const CONTRACT_MAX_ARCHIVE_BYTES = 512 << 20;
export const MIN_PART_BYTES = 5 * 1024 * 1024;
export const CONTRACT_MAX_PART_BYTES = 95 * 1024 * 1024;
export const MULTIPART_SESSION_TTL_SECONDS = 6 * 60 * 60;
export const MAX_GITHUB_ID = 2n ** 63n - 1n;

const NAME = "[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}";
const REPOSITORY = new RegExp(`^${NAME}/${NAME}$`);
const WORKFLOW = /^\.github\/workflows\/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}\.ya?ml$/;
const SHA1 = /^[0-9a-f]{40}$/;
const PRINTABLE = /^[\x21-\x7e]{1,256}$/;
const PLACEHOLDER_PREFIX = "REPLACE_WITH_";
const DECIMAL = /^(?:0|[1-9][0-9]*)$/;

function misconfigured(name) {
  return new RelayError(500, "misconfigured", "The relay is not configured.", {
    reason: `invalid configuration: ${name}`,
  });
}

function text(env, name, optional = false) {
  const value = env[name];
  if (value === undefined && optional) return undefined;
  if (typeof value !== "string" || !PRINTABLE.test(value) || value.startsWith(PLACEHOLDER_PREFIX)) {
    throw misconfigured(name);
  }
  return value;
}

function integer(env, name, { fallback, minimum, maximum }) {
  const value = env[name];
  if (value === undefined) return fallback;
  if (typeof value !== "string" || !DECIMAL.test(value)) throw misconfigured(name);
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) {
    throw misconfigured(name);
  }
  return parsed;
}

export function isCanonicalGithubId(value) {
  return (
    typeof value === "string" &&
    /^[1-9][0-9]{0,18}$/.test(value) &&
    BigInt(value) <= MAX_GITHUB_ID
  );
}

export function parseConfig(env) {
  const audience = text(env, "OIDC_AUDIENCE");
  const repository = text(env, "ALLOWED_REPOSITORY");
  if (!REPOSITORY.test(repository) || repository.split("/").some((p) => p === "." || p === "..")) {
    throw misconfigured("ALLOWED_REPOSITORY");
  }
  const repositoryId = text(env, "ALLOWED_REPOSITORY_ID");
  if (!isCanonicalGithubId(repositoryId)) throw misconfigured("ALLOWED_REPOSITORY_ID");
  const workflow = text(env, "ALLOWED_WORKFLOW");
  if (!WORKFLOW.test(workflow)) throw misconfigured("ALLOWED_WORKFLOW");
  const subject = text(env, "ALLOWED_SUBJECT");
  const event = text(env, "ALLOWED_EVENT");
  const workflowSha = text(env, "ALLOWED_WORKFLOW_SHA", true);
  if (workflowSha !== undefined && !SHA1.test(workflowSha)) {
    throw misconfigured("ALLOWED_WORKFLOW_SHA");
  }
  const maxArchiveBytes = integer(env, "MAX_ARCHIVE_BYTES", {
    fallback: CONTRACT_MAX_ARCHIVE_BYTES,
    minimum: TAR_RECORD_BYTES,
    maximum: CONTRACT_MAX_ARCHIVE_BYTES,
  });
  const maxPartBytes = integer(env, "MAX_PART_BYTES", {
    fallback: 50 * 1024 * 1024,
    minimum: MIN_PART_BYTES,
    maximum: CONTRACT_MAX_PART_BYTES,
  });
  const clockSkewSeconds = integer(env, "CLOCK_SKEW_SECONDS", {
    fallback: 30,
    minimum: 0,
    maximum: 60,
  });
  if (!env.RELAY_BUCKET || typeof env.RELAY_BUCKET.put !== "function") {
    throw misconfigured("RELAY_BUCKET");
  }
  if (!env.JTI_REPLAY_GUARD || typeof env.JTI_REPLAY_GUARD.getByName !== "function") {
    throw misconfigured("JTI_REPLAY_GUARD");
  }
  return Object.freeze({
    audience,
    repository,
    repositoryId,
    workflow,
    workflowRef: `${repository}/${workflow}@${REQUIRED_REF}`,
    subject,
    event,
    workflowSha,
    maxArchiveBytes,
    maxPartBytes,
    clockSkewSeconds,
  });
}
