import { JWKS_URL } from "./config.js";
import { MAX_JWKS_BYTES } from "./jwks.js";
import { toHex } from "./base64url.js";

export async function fetchGithubJwks() {
  const response = await fetch(JWKS_URL, {
    redirect: "manual",
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok || response.body === null) throw new Error(`JWKS status ${response.status}`);
  const chunks = [];
  let total = 0;
  for await (const chunk of response.body) {
    total += chunk.byteLength;
    if (total > MAX_JWKS_BYTES) throw new Error("JWKS response too large");
    chunks.push(chunk);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

export function createWorkerDigest() {
  const stream = new crypto.DigestStream("SHA-256");
  const writer = stream.getWriter();
  return {
    update: (chunk) => writer.write(chunk),
    async finalize() {
      await writer.close();
      return toHex(new Uint8Array(await stream.digest));
    },
  };
}

export async function digestWorkerStream(body, { signal } = {}) {
  const stream = new crypto.DigestStream("SHA-256");
  await body.pipeTo(stream, signal ? { signal } : undefined);
  return toHex(new Uint8Array(await stream.digest));
}

export function createWorkerFixedLengthStream(length) {
  return new FixedLengthStream(length);
}
