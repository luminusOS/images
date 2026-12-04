import { DurableObject } from "cloudflare:workers";

const HEX_SHA256 = /^[0-9a-f]{64}$/;
const MAX_RETENTION_SECONDS = 24 * 60 * 60;
const ABORT_RETRY_SECONDS = 60;

export class JtiReplayGuard extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(
        `CREATE TABLE IF NOT EXISTS consumed_jti (
           jti_sha256 TEXT PRIMARY KEY,
           retain_until INTEGER NOT NULL
         ) WITHOUT ROWID`,
      );
      ctx.storage.sql.exec(
        `CREATE TABLE IF NOT EXISTS attempt_locks (
           repository_id TEXT NOT NULL, run_id TEXT NOT NULL, run_attempt TEXT NOT NULL,
           mode TEXT NOT NULL CHECK(mode IN ('single', 'multipart')),
           upload_id TEXT UNIQUE,
           state TEXT NOT NULL CHECK(state IN ('active', 'completing', 'committed', 'aborted')),
           archive_key TEXT NOT NULL, receipt_key TEXT NOT NULL,
           sha TEXT NOT NULL, workflow_ref TEXT NOT NULL,
           archive_sha256 TEXT, total_bytes INTEGER, part_size INTEGER, part_count INTEGER,
           expires_at INTEGER,
           PRIMARY KEY (repository_id, run_id, run_attempt)
         ) WITHOUT ROWID`,
      );
      ctx.storage.sql.exec(
        `CREATE TABLE IF NOT EXISTS multipart_parts (
           upload_id TEXT NOT NULL, part_number INTEGER NOT NULL,
           state TEXT NOT NULL CHECK(state IN ('uploading', 'uploaded')),
           etag TEXT, part_sha256 TEXT, byte_length INTEGER NOT NULL,
           PRIMARY KEY (upload_id, part_number)
         ) WITHOUT ROWID`,
      );
      ctx.storage.sql.exec(
        `CREATE TABLE IF NOT EXISTS multipart_abort_pending (
           upload_id TEXT PRIMARY KEY,
           retry_at INTEGER NOT NULL
         ) WITHOUT ROWID`,
      );
    });
  }

  currentTimeSeconds() {
    return Math.floor(Date.now() / 1000);
  }

  async arm(deadline) {
    const armed = await this.ctx.storage.getAlarm();
    if (armed === null || armed > deadline) await this.ctx.storage.setAlarm(deadline);
  }

  reserveAttempt({ identity, uploadId = null, archiveKey, receiptKey, archiveSha256 = null,
    totalBytes = null, partSize = null, partCount = null, expiresAt = null }, mode) {
    this.ctx.storage.sql.exec(
      `DELETE FROM multipart_parts WHERE upload_id = (
         SELECT upload_id FROM attempt_locks WHERE repository_id=? AND run_id=? AND run_attempt=?
         AND state='aborted')`,
      identity.repositoryId, identity.runId, identity.runAttempt,
    );
    const rows = this.ctx.storage.sql.exec(
      `INSERT INTO attempt_locks
       (repository_id, run_id, run_attempt, mode, upload_id, state, archive_key, receipt_key,
        sha, workflow_ref, archive_sha256, total_bytes, part_size, part_count, expires_at)
       VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT DO UPDATE SET mode=excluded.mode, upload_id=excluded.upload_id,
         state='active', archive_key=excluded.archive_key, receipt_key=excluded.receipt_key,
         sha=excluded.sha, workflow_ref=excluded.workflow_ref, archive_sha256=excluded.archive_sha256,
         total_bytes=excluded.total_bytes, part_size=excluded.part_size,
         part_count=excluded.part_count, expires_at=excluded.expires_at
       WHERE attempt_locks.state='aborted' AND
         attempt_locks.repository_id=excluded.repository_id AND
         attempt_locks.run_id=excluded.run_id AND attempt_locks.run_attempt=excluded.run_attempt
       RETURNING repository_id`,
      identity.repositoryId, identity.runId, identity.runAttempt, mode, uploadId,
      archiveKey, receiptKey, identity.sha, identity.workflowRef, archiveSha256,
      totalBytes, partSize, partCount, expiresAt,
    ).toArray();
    return rows.length ? "acquired" : "object_exists";
  }

  async beginSingleAttempt(input) {
    return this.reserveAttempt(input, "single");
  }

  async finishSingleAttempt({ identity, state }) {
    if (!["committed", "aborted"].includes(state)) throw new RangeError("invalid state");
    this.ctx.storage.sql.exec(
      `UPDATE attempt_locks SET state=? WHERE repository_id=? AND run_id=? AND run_attempt=?
       AND mode='single' AND state='active' AND sha=? AND workflow_ref=?`,
      state, identity.repositoryId, identity.runId, identity.runAttempt, identity.sha, identity.workflowRef,
    );
  }

  async initMultipartSession(input) {
    if (this.ctx.storage.sql.exec(
      `SELECT upload_id FROM attempt_locks WHERE upload_id=?
       UNION ALL SELECT upload_id FROM multipart_parts WHERE upload_id=? LIMIT 1`,
      input.uploadId, input.uploadId,
    ).toArray().length) return "object_exists";
    const outcome = this.reserveAttempt(input, "multipart");
    if (outcome === "acquired") await this.arm(input.expiresAt * 1000);
    return outcome;
  }

  multipartSession(uploadId, identity) {
    const rows = this.ctx.storage.sql.exec(
      `SELECT * FROM attempt_locks WHERE upload_id=? AND mode='multipart' AND state='active'
       AND expires_at>? AND repository_id=? AND run_id=? AND run_attempt=? AND sha=? AND workflow_ref=?`,
      uploadId, this.currentTimeSeconds(), identity.repositoryId, identity.runId,
      identity.runAttempt, identity.sha, identity.workflowRef,
    ).toArray();
    return rows[0] ?? null;
  }

  expectedPartBytes(session, partNumber) {
    return partNumber === session.part_count
      ? session.total_bytes - session.part_size * (session.part_count - 1)
      : session.part_size;
  }

  async beginMultipartPart({ uploadId, partNumber, byteLength, identity }) {
    const session = this.multipartSession(uploadId, identity);
    if (session === null) return "invalid_session";
    if (!Number.isSafeInteger(partNumber) || partNumber < 1 || partNumber > session.part_count) {
      return "invalid_part_number";
    }
    if (byteLength !== this.expectedPartBytes(session, partNumber)) return "invalid_length";
    const reserved = this.ctx.storage.sql.exec(
      `INSERT INTO multipart_parts (upload_id, part_number, state, byte_length)
       VALUES (?, ?, 'uploading', ?) ON CONFLICT DO NOTHING RETURNING part_number`,
      uploadId, partNumber, byteLength,
    ).toArray();
    return reserved.length ? { archiveKey: session.archive_key } : "part_exists";
  }

  async commitMultipartPart({ uploadId, partNumber, etag, partSha256, identity }) {
    if (this.multipartSession(uploadId, identity) === null) return "invalid_session";
    if (typeof etag !== "string" || !etag || typeof partSha256 !== "string" || !HEX_SHA256.test(partSha256)) {
      return "invalid_part";
    }
    const updated = this.ctx.storage.sql.exec(
      `UPDATE multipart_parts SET state='uploaded', etag=?, part_sha256=?
       WHERE upload_id=? AND part_number=? AND state='uploading' RETURNING part_number`,
      etag, partSha256, uploadId, partNumber,
    ).toArray();
    return updated.length ? "committed" : "invalid_part";
  }

  async releaseMultipartPart({ uploadId, partNumber, identity }) {
    if (this.multipartSession(uploadId, identity) === null) return;
    this.ctx.storage.sql.exec(
      "DELETE FROM multipart_parts WHERE upload_id=? AND part_number=? AND state='uploading'",
      uploadId, partNumber,
    );
  }

  async beginMultipartComplete({ uploadId, identity }) {
    const session = this.multipartSession(uploadId, identity);
    if (session === null) return "invalid_session";
    const parts = this.ctx.storage.sql.exec(
      "SELECT * FROM multipart_parts WHERE upload_id=? AND state='uploaded' ORDER BY part_number", uploadId,
    ).toArray();
    if (parts.length !== session.part_count ||
        parts.some((part, index) => part.part_number !== index + 1) ||
        parts.reduce((total, part) => total + part.byte_length, 0) !== session.total_bytes) return "incomplete";
    this.ctx.storage.sql.exec(
      "UPDATE attempt_locks SET state='completing' WHERE upload_id=? AND state='active'", uploadId,
    );
    return { session, parts };
  }

  async finishMultipartSession({ uploadId, state }) {
    if (!["committed", "aborted"].includes(state)) throw new RangeError("invalid state");
    const updated = this.ctx.storage.sql.exec(
      "UPDATE attempt_locks SET state=? WHERE upload_id=? AND mode='multipart' AND state='completing' RETURNING upload_id",
      state, uploadId,
    ).toArray();
    if (updated.length) {
      this.ctx.storage.sql.exec("DELETE FROM multipart_abort_pending WHERE upload_id=?", uploadId);
      if (state === "aborted") {
        this.ctx.storage.sql.exec("DELETE FROM multipart_parts WHERE upload_id=?", uploadId);
      }
    }
  }

  async scheduleMultipartAbort({ uploadId }) {
    const retryAt = this.currentTimeSeconds() + ABORT_RETRY_SECONDS;
    const inserted = this.ctx.storage.sql.exec(
      `INSERT INTO multipart_abort_pending (upload_id, retry_at)
       SELECT upload_id, ? FROM attempt_locks
       WHERE upload_id=? AND mode='multipart' AND state='completing'
       ON CONFLICT(upload_id) DO UPDATE SET retry_at=excluded.retry_at RETURNING upload_id`,
      retryAt, uploadId,
    ).toArray();
    if (!inserted.length) throw new Error("multipart session is not completing");
    await this.arm(retryAt * 1000);
  }

  async consume(jtiSha256, retainUntilSeconds) {
    const now = this.currentTimeSeconds();
    if (typeof jtiSha256 !== "string" || !HEX_SHA256.test(jtiSha256)) {
      throw new RangeError("jtiSha256 must be lowercase hex SHA-256");
    }
    if (
      !Number.isSafeInteger(retainUntilSeconds) ||
      retainUntilSeconds <= now ||
      retainUntilSeconds > now + MAX_RETENTION_SECONDS
    ) {
      throw new RangeError("retainUntilSeconds out of range");
    }

    const inserted = this.ctx.storage.sql
      .exec(
        `INSERT INTO consumed_jti (jti_sha256, retain_until) VALUES (?, ?)
         ON CONFLICT (jti_sha256) DO NOTHING
         RETURNING jti_sha256`,
        jtiSha256,
        retainUntilSeconds,
      )
      .toArray();
    if (inserted.length === 0) return "replay";

    await this.arm(retainUntilSeconds * 1000);
    return "consumed";
  }

  async alarm() {
    const now = this.currentTimeSeconds();
    this.ctx.storage.sql.exec("DELETE FROM consumed_jti WHERE retain_until <= ?", now);
    const pending = this.ctx.storage.sql.exec(
      `SELECT a.upload_id, a.archive_key FROM multipart_abort_pending p
       JOIN attempt_locks a ON a.upload_id=p.upload_id
       WHERE p.retry_at<=? AND a.mode='multipart' AND a.state='completing'`, now,
    ).toArray();
    for (const session of pending) {
      try {
        await this.env.RELAY_BUCKET.resumeMultipartUpload(session.archive_key, session.upload_id).abort();
      } catch {
        this.ctx.storage.sql.exec(
          "UPDATE multipart_abort_pending SET retry_at=? WHERE upload_id=?",
          now + ABORT_RETRY_SECONDS, session.upload_id,
        );
        continue;
      }
      await this.finishMultipartSession({ uploadId: session.upload_id, state: "aborted" });
    }
    const expired = this.ctx.storage.sql.exec(
      "SELECT upload_id, archive_key FROM attempt_locks WHERE mode='multipart' AND state='active' AND expires_at<=?", now,
    ).toArray();
    for (const session of expired) {
      await this.env.RELAY_BUCKET.resumeMultipartUpload(session.archive_key, session.upload_id).abort();
      this.ctx.storage.sql.exec(
        "UPDATE attempt_locks SET state='aborted' WHERE upload_id=? AND state='active' AND expires_at<=?",
        session.upload_id, now,
      );
      this.ctx.storage.sql.exec("DELETE FROM multipart_parts WHERE upload_id=?", session.upload_id);
    }
    const { next } = this.ctx.storage.sql
      .exec(`SELECT MIN(deadline) AS next FROM (
        SELECT retain_until AS deadline FROM consumed_jti
        UNION ALL SELECT expires_at AS deadline FROM attempt_locks
        WHERE mode='multipart' AND state='active'
        UNION ALL SELECT retry_at AS deadline FROM multipart_abort_pending
      )`)
      .one();
    if (next !== null) {
      await this.ctx.storage.setAlarm(next * 1000);
    }
  }
}
