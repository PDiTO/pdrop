import { DurableObject } from "cloudflare:workers";

export function randomId(bytes) {
  return btoa(
    String.fromCharCode(...crypto.getRandomValues(new Uint8Array(bytes))),
  )
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

// One strongly consistent registry per installation. Downloads go directly to R2.
export class Registry extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS pending (
        code TEXT PRIMARY KEY, digest TEXT UNIQUE, name TEXT, expires INTEGER
      );
      CREATE TABLE IF NOT EXISTS devices (
        id TEXT PRIMARY KEY, digest TEXT UNIQUE, name TEXT, created INTEGER, used INTEGER
      );
      CREATE TABLE IF NOT EXISTS expiry (key TEXT PRIMARY KEY, expires INTEGER);
      CREATE INDEX IF NOT EXISTS by_expiry ON expiry(expires);
    `);
  }

  start(digest, name) {
    this.sql.exec("DELETE FROM pending WHERE expires <= ?", Date.now());
    if (this.sql.exec("SELECT COUNT(*) AS n FROM pending").one().n >= 100)
      return null;
    const code = Array.from(
      crypto.getRandomValues(new Uint8Array(10)),
      (b) => "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[b % 32],
    ).join("");
    const expires = Date.now() + 600000;
    this.sql.exec(
      "INSERT OR IGNORE INTO pending VALUES (?,?,?,?)",
      code,
      digest,
      name,
      expires,
    );
    return { code, expires };
  }

  pending(code) {
    return this.sql
      .exec(
        "SELECT name, expires FROM pending WHERE code=? AND expires>?",
        code,
        Date.now(),
      )
      .toArray()[0];
  }

  approve(code) {
    return this.ctx.storage.transactionSync(() => {
      const [entry] = this.sql
        .exec(
          "DELETE FROM pending WHERE code=? AND expires>? RETURNING digest,name",
          code,
          Date.now(),
        )
        .toArray();
      if (!entry) return false;
      this.sql.exec(
        "INSERT INTO devices VALUES (?,?,?,?,?)",
        randomId(12),
        entry.digest,
        entry.name,
        Date.now(),
        Date.now(),
      );
      return true;
    });
  }

  identify(digest) {
    const [device] = this.sql
      .exec("SELECT id,name,created,used FROM devices WHERE digest=?", digest)
      .toArray();
    if (device && Date.now() - device.used > 60000)
      this.sql.exec(
        "UPDATE devices SET used=? WHERE id=?",
        Date.now(),
        device.id,
      );
    return device;
  }

  list() {
    return this.sql
      .exec("SELECT id,name,created,used FROM devices ORDER BY used DESC")
      .toArray();
  }

  revoke(id) {
    return this.sql.exec("DELETE FROM devices WHERE id=?", id).rowsWritten > 0;
  }

  async schedule(key, expires) {
    this.sql.exec("INSERT OR REPLACE INTO expiry VALUES (?,?)", key, expires);
    await this.ctx.blockConcurrencyWhile(async () => {
      const current = await this.ctx.storage.getAlarm();
      if (current === null || current > expires)
        await this.ctx.storage.setAlarm(expires);
    });
  }

  async alarm() {
    const due = this.sql
      .exec("SELECT key FROM expiry WHERE expires<=? LIMIT 100", Date.now())
      .toArray();
    if (due.length) {
      await this.env.FILES.delete(due.map((x) => x.key));
      for (const { key } of due)
        this.sql.exec("DELETE FROM expiry WHERE key=?", key);
    }
    const next = this.sql
      .exec("SELECT MIN(expires) AS next FROM expiry")
      .one().next;
    if (next) await this.ctx.storage.setAlarm(next);
  }
}
