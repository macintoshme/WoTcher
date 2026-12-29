import { createHmac, randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { canonicalBytes, isKeyId, normalizeHandle } from '@wotcher/protocol';
import type { Config } from './config.js';
import { audit } from './db.js';

/**
 * Grants & session tokens (02/05/07-A).
 *
 * The grant IS the verified-login assertion: minted by the app's middleware
 * (or the proxy guard) with the shared HMAC secret, single-use, short TTL,
 * carrying a normalized handle + origin. It is the ONLY path by which the
 * WoTcher ever learns a handle (08 T9) — and `email_verified` must be true,
 * which we enforce here even though the middleware should never mint one
 * otherwise (defense in depth).
 *
 * Tokens are opaque (05 v1): random bytes, server-side rotation state,
 * bound to (chain, handle, origin). Reuse of a rotated token revokes the
 * whole chain → forces re-login (refresh-token semantics).
 */

const grantShape = z
  .object({
    v: z.literal(1),
    typ: z.literal('grant'),
    handle: z.string(),
    origin: z.string(),
    iat: z.number().int(),
    exp: z.number().int(),
    jti: z.string().min(8),
    email_verified: z.literal(true),
    invite_exempt: z.boolean().optional(),
    /** optional D021 redemption: spend an Owner invite at this login */
    invite_code: z.string().regex(/^[0-9a-f]{32}$/).optional(),
  })
  .strict();
type GrantPayload = z.infer<typeof grantShape>;

export class SessionError extends Error {
  constructor(
    readonly code: 'bad-grant' | 'grant-used' | 'grant-expired' | 'bad-token' | 'expired' | 'revoked' | 'cap-reached' | 'reuse',
    message: string
  ) {
    super(`${code}: ${message}`);
    this.name = 'SessionError';
  }
}

function hmac(secret: Buffer, data: string): Buffer {
  return createHmac('sha256', secret).update(data).digest();
}

/** Wire form: `<b64u canonical payload>.<b64u hmac>` (middleware→WoTcher). */
export function encodeGrant(payload: GrantPayload, secret: Buffer): string {
  const body = Buffer.from(canonicalBytes(grantShape.parse(payload))).toString('base64url');
  return `${body}.${hmac(secret, body).toString('base64url')}`;
}

export function mintGrant(opts: {
  handle: string;
  origin: string;
  now: number;
  ttlSeconds: number;
  inviteExempt?: boolean;
  inviteCode?: string;
}): GrantPayload {
  const handle = normalizeHandle(opts.handle);
  if (!handle) throw new Error(`handle does not normalize: ${JSON.stringify(opts.handle)}`);
  return {
    v: 1,
    typ: 'grant',
    handle,
    origin: opts.origin,
    iat: opts.now,
    exp: opts.now + opts.ttlSeconds,
    jti: randomBytes(16).toString('hex'),
    email_verified: true,
    ...(opts.inviteExempt ? { invite_exempt: true } : {}),
    ...(opts.inviteCode ? { invite_code: opts.inviteCode } : {}),
  };
}

interface SessionRow {
  token_hash: string;
  chain_id: string;
  handle: string;
  origin: string;
  key_claim: string;
  generation: number;
  issued_at: number;
  expires_at: number;
  status: 'active' | 'rotated' | 'revoked';
}

export interface SessionContext {
  chainId: string;
  handle: string;
  origin: string;
  keyClaim: string;
  generation: number;
}

const hashToken = (t: string) => createHash('sha256').update(t).digest('hex');
const newToken = () => randomBytes(32).toString('base64url');

export class Sessions {
  constructor(
    private readonly db: DatabaseSync,
    private readonly cfg: Config,
    private readonly grantSecret: Buffer,
    private readonly now: () => number
  ) {}

  /** Middleware → client handoff. Single-use; strict checks (08 T9). */
  redeemGrant(
    grantText: string,
    keyClaim: string
  ): { token: string; expires_in: number; handle: string; invite_code?: string } {
    const now = this.now();
    if (!isKeyId(keyClaim)) throw new SessionError('bad-grant', 'key claim is not a wot1 key id');

    const dot = grantText.lastIndexOf('.');
    if (dot <= 0) throw new SessionError('bad-grant', 'malformed grant');
    const body = grantText.slice(0, dot);
    const mac = grantText.slice(dot + 1);
    let macBytes: Buffer;
    let bodyBytes: Buffer;
    try {
      macBytes = Buffer.from(mac, 'base64url');
      bodyBytes = Buffer.from(body, 'base64url');
      if (macBytes.length !== 32 || bodyBytes.length === 0) throw new Error('lengths');
    } catch {
      throw new SessionError('bad-grant', 'malformed grant encoding');
    }
    const expected = hmac(this.grantSecret, body);
    if (macBytes.length !== expected.length || !timingSafeEqual(macBytes, expected)) {
      throw new SessionError('bad-grant', 'HMAC mismatch');
    }

    let payload: GrantPayload;
    try {
      payload = grantShape.parse(JSON.parse(bodyBytes.toString('utf8')));
    } catch {
      throw new SessionError('bad-grant', 'grant payload rejected');
    }
    if (payload.handle !== normalizeHandle(payload.handle)) {
      throw new SessionError('bad-grant', 'grant handle is not normalized (D014)');
    }
    if (payload.origin !== this.cfg.site.origin) {
      throw new SessionError('bad-grant', `grant origin ${payload.origin} != this site`);
    }
    if (payload.exp <= now) throw new SessionError('grant-expired', 'grant expired');
    if (payload.iat > now + 30) throw new SessionError('bad-grant', 'grant issued in the future');

    const used = this.db.prepare('SELECT jti FROM used_grants WHERE jti = ?').get(payload.jti);
    if (used) throw new SessionError('grant-used', 'grant already redeemed (single-use)');
    this.db.prepare('INSERT INTO used_grants (jti, used_at) VALUES (?, ?)').run(payload.jti, now);

    const chainId = randomBytes(16).toString('hex');
    const token = newToken();
    this.db
      .prepare(
        'INSERT INTO sessions (token_hash, chain_id, handle, origin, key_claim, generation, issued_at, expires_at, status) VALUES (?,?,?,?,?,?,?,?,?)'
      )
      .run(hashToken(token), chainId, payload.handle, payload.origin, keyClaim, 0, now, now + this.cfg.session.token_ttl, 'active');
    this.db
      .prepare(
        `INSERT INTO handles (handle, first_seen_at, invite_exempt) VALUES (?,?,?)
         ON CONFLICT(handle) DO UPDATE SET
           invite_exempt = MAX(invite_exempt, excluded.invite_exempt)`
      )
      .run(payload.handle, now, payload.invite_exempt === true ? 1 : 0);
    audit(this.db, keyClaim, 'session.redeem', { gen: 0 });
    return {
      token,
      expires_in: this.cfg.session.token_ttl,
      handle: payload.handle,
      ...(payload.invite_code ? { invite_code: payload.invite_code } : {}),
    };
  }

  /** Rotate (POST /session/rotate): cap the chain, detect reuse. */
  rotate(token: string): { token: string; expires_in: number } {
    const now = this.now();
    const row = this.findByToken(token);
    if (!row) throw new SessionError('bad-token', 'unknown token');
    if (row.status === 'revoked') throw new SessionError('revoked', 'chain revoked');
    if (row.status === 'rotated') {
      // reuse of a spent token: the chain is burned (rotation state theft)
      this.db.prepare('UPDATE sessions SET status = ? WHERE chain_id = ?').run('revoked', row.chain_id);
      audit(this.db, row.key_claim, 'session.reuse_revoke', {});
      throw new SessionError('reuse', 'token reuse detected; chain revoked — re-login required');
    }
    if (row.expires_at <= now) throw new SessionError('expired', 'token expired');

    const chainStart = this.db
      .prepare('SELECT MIN(issued_at) AS t FROM sessions WHERE chain_id = ?')
      .get(row.chain_id) as { t: number };
    if (now - chainStart.t > this.cfg.session.chain_window) {
      throw new SessionError('cap-reached', 'chain window exceeded — re-login required');
    }
    if (row.generation + 1 > this.cfg.session.refresh_cap) {
      throw new SessionError('cap-reached', 'refresh cap reached — re-login required');
    }

    const fresh = newToken();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const flipped = this.db
        .prepare("UPDATE sessions SET status = 'rotated' WHERE token_hash = ? AND status = 'active'")
        .run(hashToken(token));
      if (flipped.changes !== 1) throw new SessionError('bad-token', 'concurrent rotation'); // raced
      this.db
        .prepare(
          'INSERT INTO sessions (token_hash, chain_id, handle, origin, key_claim, generation, issued_at, expires_at, status) VALUES (?,?,?,?,?,?,?,?,?)'
        )
        .run(hashToken(fresh), row.chain_id, row.handle, row.origin, row.key_claim, row.generation + 1, now, now + this.cfg.session.token_ttl, 'active');
      this.db.exec('COMMIT');
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
    audit(this.db, row.key_claim, 'session.rotate', { gen: row.generation + 1 });
    return { token: fresh, expires_in: this.cfg.session.token_ttl };
  }

  revoke(token: string): void {
    const row = this.findByToken(token);
    if (!row) return;
    this.db.prepare('UPDATE sessions SET status = ? WHERE chain_id = ?').run('revoked', row.chain_id);
    audit(this.db, row.key_claim, 'session.revoke', {});
  }

  /** Auth surface for API A: valid active token → session context. */
  lookup(token: string): SessionContext | null {
    const row = this.findByToken(token);
    if (!row || row.status !== 'active') return null;
    if (row.expires_at <= this.now()) return null;
    return {
      chainId: row.chain_id,
      handle: row.handle,
      origin: row.origin,
      keyClaim: row.key_claim,
      generation: row.generation,
    };
  }

  private findByToken(token: string): SessionRow | null {
    const row = this.db.prepare('SELECT * FROM sessions WHERE token_hash = ?').get(hashToken(token)) as
      | SessionRow
      | undefined;
    return row ?? null;
  }
}
