import { DurableObject } from "cloudflare:workers";

const HEX_SHA256 = /^[0-9a-f]{64}$/;
const MAX_RETENTION_SECONDS = 24 * 60 * 60;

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
    });
  }

  currentTimeSeconds() {
    return Math.floor(Date.now() / 1000);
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

    const deadline = retainUntilSeconds * 1000;
    const armed = await this.ctx.storage.getAlarm();
    if (armed === null || armed > deadline) await this.ctx.storage.setAlarm(deadline);
    return "consumed";
  }

  async alarm() {
    const now = this.currentTimeSeconds();
    this.ctx.storage.sql.exec("DELETE FROM consumed_jti WHERE retain_until <= ?", now);
    const { next } = this.ctx.storage.sql
      .exec("SELECT MIN(retain_until) AS next FROM consumed_jti")
      .one();
    if (next !== null) {
      await this.ctx.storage.setAlarm(next * 1000);
    }
  }
}
