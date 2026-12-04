import { decodeBase64Url } from "./base64url.js";
import { parseStrictJson } from "./strict-json.js";

export const MAX_JWKS_BYTES = 65536;
const MAX_KEYS = 32;
const MEMBERS = new Set(["kty", "kid", "alg", "use", "key_ops", "n", "e", "x5c", "x5t", "x5t#S256"]);
const PUBLIC_EXPONENT = [1, 0, 1];

export class JwksUnavailableError extends Error {
  constructor(message = "JWKS unavailable", options) {
    super(message, options);
    this.name = "JwksUnavailableError";
  }
}

function modulusBits(modulus) {
  if (modulus.length === 0 || modulus[0] === 0) return 0;
  return (modulus.length - 1) * 8 + (32 - Math.clz32(modulus[0]));
}

async function importUsableKey(jwk) {
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) return null;
  if (!Object.keys(jwk).every((name) => MEMBERS.has(name))) return null;
  if (jwk.kty !== "RSA" || typeof jwk.kid !== "string" || jwk.kid.length === 0) return null;
  if (jwk.alg !== undefined && jwk.alg !== "RS256") return null;
  if (jwk.use !== undefined && jwk.use !== "sig") return null;
  if (jwk.key_ops !== undefined && !(Array.isArray(jwk.key_ops) && jwk.key_ops.length === 1 && jwk.key_ops[0] === "verify")) {
    return null;
  }
  try {
    const modulus = decodeBase64Url(jwk.n);
    const exponent = decodeBase64Url(jwk.e);
    const bits = modulusBits(modulus);
    if (bits < 2048 || bits > 4096) return null;
    if (exponent.length !== 3 || !PUBLIC_EXPONENT.every((byte, i) => exponent[i] === byte)) return null;
    return await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
  } catch {
    return null;
  }
}

async function parseJwks(raw) {
  const bytes = raw instanceof ArrayBuffer ? new Uint8Array(raw) : raw;
  if (!(bytes instanceof Uint8Array) || bytes.length === 0 || bytes.length > MAX_JWKS_BYTES) {
    throw new JwksUnavailableError("JWKS document has an invalid size");
  }
  let document;
  try {
    document = parseStrictJson(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch (error) {
    throw new JwksUnavailableError("JWKS document is not strict JSON", { cause: error });
  }
  const names = Object.keys(document ?? {});
  if (
    typeof document !== "object" ||
    Array.isArray(document) ||
    names.length !== 1 ||
    names[0] !== "keys" ||
    !Array.isArray(document.keys) ||
    document.keys.length > MAX_KEYS
  ) {
    throw new JwksUnavailableError("JWKS document has an invalid shape");
  }
  const occurrences = new Map();
  for (const jwk of document.keys) {
    const kid = typeof jwk?.kid === "string" ? jwk.kid : null;
    if (kid !== null) occurrences.set(kid, (occurrences.get(kid) ?? 0) + 1);
  }
  const keys = new Map();
  for (const jwk of document.keys) {
    if (occurrences.get(jwk?.kid) !== 1) continue;
    const key = await importUsableKey(jwk);
    if (key !== null) keys.set(jwk.kid, key);
  }
  return keys;
}

export class JwksCache {
  #fetchJwks;
  #now;
  #ttlMs;
  #maxStaleMs;
  #minRefetchMs;
  #keys = new Map();
  #fetchedAt = null;
  #lastAttemptAt = null;
  #inflight = null;

  constructor({ fetchJwks, now, ttlMs = 600_000, maxStaleMs = 3_600_000, minRefetchMs = 60_000 }) {
    this.#fetchJwks = fetchJwks;
    this.#now = now;
    this.#ttlMs = ttlMs;
    this.#maxStaleMs = maxStaleMs;
    this.#minRefetchMs = minRefetchMs;
  }

  async getKey(kid) {
    const start = this.#now();
    const fresh = this.#fetchedAt !== null && start - this.#fetchedAt < this.#ttlMs;
    if (fresh && this.#keys.has(kid)) return this.#keys.get(kid);

    const cooling = this.#lastAttemptAt !== null && start - this.#lastAttemptAt < this.#minRefetchMs;
    let attempted = false;
    let refreshed = false;
    if (!cooling || this.#inflight !== null) {
      attempted = true;
      try {
        await this.#refresh();
        refreshed = true;
      } catch {
        refreshed = false;
      }
    }

    const age = this.#fetchedAt === null ? Infinity : this.#now() - this.#fetchedAt;
    if (!refreshed && age >= this.#maxStaleMs) {
      throw new JwksUnavailableError("JWKS cache expired and refresh failed");
    }
    const key = this.#keys.get(kid) ?? null;
    if (key === null && !refreshed && (attempted || this.#fetchedAt === null)) {
      throw new JwksUnavailableError("JWKS refresh failed");
    }
    return key;
  }

  #refresh() {
    if (this.#inflight === null) {
      this.#lastAttemptAt = this.#now();
      this.#inflight = (async () => {
        try {
          const keys = await parseJwks(await this.#fetchJwks());
          this.#keys = keys;
          this.#fetchedAt = this.#now();
        } catch (error) {
          throw error instanceof JwksUnavailableError
            ? error
            : new JwksUnavailableError("JWKS fetch failed", { cause: error });
        } finally {
          this.#inflight = null;
        }
      })();
    }
    return this.#inflight;
  }
}
