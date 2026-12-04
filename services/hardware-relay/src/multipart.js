import { MIN_PART_BYTES, TAR_RECORD_BYTES } from "./config.js";
import { RelayError } from "./errors.js";
import { parseStrictJson } from "./strict-json.js";

const SHA256 = /^[a-f0-9]{64}$/;
const FIELDS = ["archive_sha256", "total_bytes", "part_size"];

export function parseMultipartInit(text, { maxArchiveBytes, maxPartBytes }) {
  let value;
  try {
    value = parseStrictJson(text);
  } catch {
    throw new RelayError(400, "invalid_multipart_init", "The multipart request is invalid.");
  }
  if (
    value === null || typeof value !== "object" || Array.isArray(value) ||
    Object.keys(value).length !== FIELDS.length || !FIELDS.every((field) => Object.hasOwn(value, field)) ||
    typeof value.archive_sha256 !== "string" || !SHA256.test(value.archive_sha256) ||
    !Number.isSafeInteger(value.total_bytes) || value.total_bytes < 1 || value.total_bytes > maxArchiveBytes ||
    value.total_bytes % TAR_RECORD_BYTES !== 0 ||
    !Number.isSafeInteger(value.part_size) || value.part_size < MIN_PART_BYTES || value.part_size > maxPartBytes
  ) {
    throw new RelayError(400, "invalid_multipart_init", "The multipart request is invalid.");
  }
  const partCount = Math.ceil(value.total_bytes / value.part_size);
  if (partCount > 1000) {
    throw new RelayError(400, "invalid_multipart_init", "The multipart request is invalid.");
  }
  return {
    archiveSha256: value.archive_sha256,
    totalBytes: value.total_bytes,
    partSize: value.part_size,
    partCount,
  };
}
