import { Hono, type Context } from 'hono';
import { cors } from 'hono/cors';
import { createHash, timingSafeEqual } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import {
  canonicalize,
  casAdvance,
  isKeyId,
  LIMITS,
  normalizeHandle,
  signVerdict,
  VERDICT_MAX_TTL,
  verifyArtifact,
  VerifyError,
  type Artifact,
  type KeyPair,
  type Snapshot,
} from '@wotcher/protocol';
import type { Config } from './config.js';
import { ApiError, ERROR_VERSION, VERIFY_HTTP } from './errors.js';
import { audit, getMeta, handleHash } from './db.js';
import type { Journal } from './journal.js';
import { signCheckpoint } from './checkpoint.js';
import { Sessions, SessionError, type SessionContext } from './sessions.js';
import { deriveState } from './state.js';
import type { RateLimiter } from './ratelimit.js';

/**
 * API A (extension, session-token authenticated) + the read-only slice of
 * API B (governance) that Phase 1 needs. Verdicts are Phase 2.
 *
 * Design rules encoded here:
 *  - the handle is asserted ONLY by the session token (05: snapshots carry
 *    no handle field); the key is asserted ONLY by the seal;
 *  - every write re-derives state from the journal (verify-on-read);
 *  - CAS is against journal-derived slots, never a mutable cache;
 *  - `vouch_spread` rides the requester's own responses only (05);
 *  - governance renders are audit-logged (D019).
 */

export interface AppDeps {
  cfg: Config;
  db: DatabaseSync;
  journal: Journal;
  serviceKey: KeyPair;
  sessions: Sessions;
  limiter: RateLimiter;
  serviceToken: Buffer;
  now?: () => number;
  log?: (msg: string) => void;
}

type Vars = { Variables: { session: SessionContext } };
type Ctx = Context<Vars>;

export function createApp(deps: AppDeps): Hono<Vars> {
  const { cfg, db, journal, serviceKey, sessions, limiter } = deps;
  const now = deps.now ?? (() => Math.floor(Date.now() / 1000));
  const log = deps.log ?? ((m: string) => console.error(`[wotcher] ${m}`));
  const app = new Hono<Vars>();

  // API A is called from an EXTENSION origin (WoTched's service worker), so
  // it must survive a CORS preflight. Safe by construction: every API A
  // mutation authenticates with a bearer token (session or service), never
  // cookies — there is no ambient authority for a cross-origin request to
  // ride, so `credentials` stays off and the origin is reflected as-is.
  app.use(
    '/api/v1/*',
    cors({
      origin: (origin) => origin || '*',
      allowMethods: ['GET', 'POST', 'PUT', 'OPTIONS'],
      allowHeaders: ['authorization', 'content-type'],
      maxAge: 600,
      credentials: false,
    })
  );

  app.onError((err, c) => {
    if (err instanceof ApiError) return c.json(err.toBody(), err.status as 400);
    if (err instanceof VerifyError) {
      const status = VERIFY_HTTP[err.code] ?? 400;
      return c.json({ error: { version: ERROR_VERSION, code: err.code, message: err.message } }, status as 400);
    }
    if (err instanceof SessionError) {
      return c.json({ error: { version: ERROR_VERSION, code: err.code, message: err.message } }, 401);
    }
    if (err instanceof SyntaxError) {
      return c.json({ error: { version: ERROR_VERSION, code: 'parse', message: 'request body is not valid JSON' } }, 400);
    }
    log(`unhandled error: ${err.stack ?? err}`);
    return c.json({ error: { version: ERROR_VERSION, code: 'internal', message: 'internal error' } }, 500);
  });

  const clientIp = (c: Ctx) =>
    c.req.header('x-forwarded-for')?.split(',')[0]?.trim() || c.req.header('x-real-ip') || 'unknown';

  const ipLimited = async (c: Ctx, next: () => Promise<void>) => {
    const r = limiter.allow(`ip:${clientIp(c)}`, cfg.rate_limits.ip_requests_per_min, 60, now());
    if (!r.allowed) throw new ApiError(429, 'rate-limited', 'too many requests', { retry_after: r.retryAfter });
    await next();
  };

  /** Store canonical bytes so artifact_hash is transport-independent (05 rule 1). */
  const canonicalText = (artifact: Artifact, sig: string): string => {
    const text = canonicalize({ ...(artifact as object), sig });
    if (text === undefined) throw new ApiError(400, 'schema', 'artifact did not canonicalize');
    return text;
  };

  const freshCheckpoint = () =>
    signCheckpoint(
      { v: 1, typ: 'checkpoint', iss: serviceKey.keyId, size: journal.size, root: journal.currentRoot(), time: now() },
      serviceKey
    );

  const bearer = (c: Ctx) => {
    const h = c.req.header('authorization') ?? '';
    return h.startsWith('Bearer ') ? h.slice(7) : '';
  };

  // ---------------- discovery (public) ----------------

  app.get('/.well-known/wotcher', (c) =>
    c.json({
      v: 1,
      api: ERROR_VERSION,
      origin: cfg.site.origin,
      service_key_id: serviceKey.keyId,
      service_pubkey: Buffer.from(serviceKey.publicKey).toString('hex'),
      policy_digest: getMeta(db, 'policy_digest') ?? null,
      policy_epoch: Number(getMeta(db, 'policy_epoch') ?? '0'),
      latest_checkpoint: journal.latestCheckpoint(),
      time: now(),
    })
  );

  // ---------------- session (grants carry their own authority) ----------------

  app.post('/api/v1/session', ipLimited, async (c) => {
    const body = (await c.req.json()) as { grant?: unknown; key?: unknown };
    if (typeof body.grant !== 'string' || typeof body.key !== 'string') {
      throw new ApiError(400, 'schema', 'expected {grant, key}');
    }
    const out = sessions.redeemGrant(body.grant, body.key);
    let invite_redeemed = false;
    if (out.invite_code) {
      // D021: spending the code lifts seasoning + records redemption; the
      // class it grants comes from the Owner's journal record, not this call
      const st = deriveState(db, cfg, now());
      invite_redeemed = st.redeemInvite(db, out.invite_code, out.handle).applied;
    }
    return c.json({ ...out, invite_redeemed });
  });

  app.post('/api/v1/session/rotate', ipLimited, async (c) => {
    const body = (await c.req.json()) as { token?: unknown };
    if (typeof body.token !== 'string') throw new ApiError(400, 'schema', 'expected {token}');
    return c.json(sessions.rotate(body.token));
  });

  app.post('/api/v1/session/revoke', ipLimited, async (c) => {
    const body = (await c.req.json()) as { token?: unknown };
    if (typeof body.token === 'string') sessions.revoke(body.token);
    return c.json({ ok: true });
  });

  // ---------------- API A (session-token authenticated) ----------------

  const requireSession = async (c: Ctx, next: () => Promise<void>) => {
    const token = bearer(c);
    const session = token ? sessions.lookup(token) : null;
    if (!session) throw new ApiError(401, 'unauthorized', 'valid session token required');
    if (session.origin !== cfg.site.origin) {
      throw new ApiError(401, 'unauthorized', 'session bound to a different origin');
    }
    c.set('session', session);
    await next();
  };

  app.use('/api/v1/snapshot', requireSession, ipLimited);
  app.use('/api/v1/messages', requireSession, ipLimited);

  app.get('/api/v1/snapshot', (c) => {
    const session = c.get('session');
    const st = deriveState(db, cfg, now());
    const voice = st.current.get(session.handle);
    const body: Record<string, unknown> = {
      slot: voice?.slot ?? 0,
      pointer_key_id: voice?.signerKeyId ?? null,
      snapshot: voice?.artifact ?? null, // canonical text; client re-verifies the seal (05 audit)
      checkpoint: freshCheckpoint(),
      vouch_spread: st.vouchSpread(session.handle),
      // never-silent constitution: if a governance override stands against
      // THIS subject, the client must be able to say so (04/D010 lineage)
      override: st.overrideOf(session.handle),
      // trust-health (06): how many live trust links support YOUR access —
      // count only, never identities; drives the client's sole-sponsor warning
      sponsors: st.sponsorCount(session.handle),
    };
    if (c.req.query('history') === '1') {
      body.history = db
        .prepare(
          "SELECT seq, slot, signer_key_id, artifact, ingested_at FROM journal WHERE kind = 'snapshot' AND handle = ? ORDER BY slot"
        )
        .all(session.handle);
    }
    return c.json(body);
  });

  app.put('/api/v1/snapshot', (c) => {
    const session = c.get('session');
    const handle = session.handle; // THE handle — never from the artifact body (05)
    return (async () => {
      const raw = await c.req.text();
      if (Buffer.byteLength(raw, 'utf8') > LIMITS.artifactBytes) {
        throw new ApiError(413, 'limits', `artifact exceeds ${LIMITS.artifactBytes} bytes`);
      }
      const st = deriveState(db, cfg, now());

      const rl = limiter.allow(`snap:${handle}`, cfg.rate_limits.snapshot_writes_per_hour, 3600, now());
      if (!rl.allowed) throw new ApiError(429, 'rate-limited', 'snapshot write rate limit', { retry_after: rl.retryAfter });

      const { artifact, signer, sig } = verifyArtifact(raw, { now: now(), origin: cfg.site.origin });
      if (artifact.type !== 'snapshot') throw new ApiError(400, 'schema', 'expected a snapshot artifact');
      const snapshot = artifact as Snapshot;
      if (st.revokedKeyIds.has(signer.kid)) {
        throw new ApiError(403, 'revoked', 'signing key has a published revocation');
      }

      const currentSlot = st.current.get(handle)?.slot ?? 0;
      const cas = casAdvance(currentSlot, snapshot.base_slot);
      const spread = st.vouchSpread(handle);
      if (!cas.ok) {
        if (cas.reason === 'stale') {
          // 05: 409 + current → client re-merges and retries
          throw new ApiError(409, 'slot-stale', 'base_slot is behind the current slot', {
            current_slot: cas.current,
            current_snapshot: st.current.get(handle)?.artifact ?? null,
            vouch_spread: spread,
          });
        }
        throw new ApiError(400, 'slot-future', `base_slot ${snapshot.base_slot} is ahead of slot ${cas.current}`);
      }

      // accept: journal first (the truth), then cache columns for governance views
      const appended = journal.append({
        kind: 'snapshot',
        handle,
        slot: cas.slot,
        signerKeyId: signer.kid,
        artifactText: canonicalText(artifact, sig),
      });
      updatePointerCache(db, handle, signer.kid, now());
      audit(db, signer.kid, 'snapshot.accept', {
        handle: handleHash(db, handle),
        slot: cas.slot,
        seq: appended.seq,
      });

      return c.json({
        slot: cas.slot,
        seq: appended.seq,
        inclusion_proof: appended.inclusion_proof,
        checkpoint: appended.checkpoint,
        vouch_spread: spread,
        override: st.overrideOf(handle),
        sponsors: st.sponsorCount(handle),
      });
    })();
  });

  app.post('/api/v1/messages', (c) => {
    const session = c.get('session');
    return (async () => {
      const raw = await c.req.text();
      if (Buffer.byteLength(raw, 'utf8') > LIMITS.artifactBytes) {
        throw new ApiError(413, 'limits', `artifact exceeds ${LIMITS.artifactBytes} bytes`);
      }
      const st = deriveState(db, cfg, now());
      const { artifact, signer, sig } = verifyArtifact(raw, { now: now(), origin: cfg.site.origin });
      if (artifact.type !== 'message') throw new ApiError(400, 'schema', 'expected a message artifact');
      if (artifact.kind === 'invite') {
        // routing rule, not a trust rule: invites are governance objects
        // and travel on API B with the service token (07)
        throw new ApiError(400, 'schema', 'invite artifacts go to POST /api/v1/invite');
      }
      if (artifact.kind === 'governance') {
        // same: a mod/Owner act arrives on the governance actions route,
        // where the signer is checked against config (07). This route must
        // not be a way for any member to inject pauses or clears.
        throw new ApiError(400, 'schema', 'governance acts go to POST /api/v1/governance/actions');
      }
      if (st.revokedKeyIds.has(signer.kid)) throw new ApiError(403, 'revoked', 'signing key has a published revocation');

      if (artifact.kind === 'report') {
        const rl = limiter.allow(
          `report:${session.handle}`,
          cfg.governance.reports_per_window,
          cfg.governance.report_rate_limit,
          now()
        );
        if (!rl.allowed) throw new ApiError(429, 'rate-limited', 'report rate limit', { retry_after: rl.retryAfter });
      }

      const appended = journal.append({
        kind: 'message',
        handle: null,
        slot: null,
        signerKeyId: signer.kid,
        artifactText: canonicalText(artifact, sig),
      });
      audit(db, signer.kid, `${artifact.kind}.accept`, {
        seq: appended.seq,
        ...(artifact.kind === 'revocation' ? { target: artifact.target } : {}),
      });
      return c.json({
        seq: appended.seq,
        inclusion_proof: appended.inclusion_proof,
        checkpoint: appended.checkpoint,
        vouch_spread: st.vouchSpread(session.handle),
        override: st.overrideOf(session.handle),
        sponsors: st.sponsorCount(session.handle),
      });
    })();
  });

  // ---------------- API B (read slice; service-token authenticated) ----------------

  const requireServiceToken = async (c: Ctx, next: () => Promise<void>) => {
    // presented as hex (HTTP headers carry text, not raw bytes)
    const presented = Buffer.from(bearer(c), 'hex');
    if (presented.length !== deps.serviceToken.length || !timingSafeEqual(presented, deps.serviceToken)) {
      throw new ApiError(401, 'unauthorized', 'service token required');
    }
    await next();
  };

  app.get('/api/v1/governance/key-changes', requireServiceToken, (c) => {
    const since = Number(c.req.query('since') ?? '0');
    const st = deriveState(db, cfg, now());
    const changes = st.keyChanges.filter((k) => k.at >= since);
    audit(db, 'api-b', 'governance.render', { view: 'key-changes', count: changes.length }); // D019: every render logged
    return c.json({ key_changes: changes, tamper_reports: st.tamper });
  });

  app.get('/api/v1/governance/reports', requireServiceToken, (c) => {
    const st = deriveState(db, cfg, now());
    audit(db, 'api-b', 'governance.render', { view: 'reports', count: st.reports.length });
    return c.json({
      reports: st.reports.map(({ row, report }) => ({
        seq: row.seq,
        reporter_key_id: row.signer_key_id,
        sub: report.sub,
        reason: report.reason,
        links: report.links ?? [],
        evidence: report.evidence ?? [],
        ingested_at: row.ingested_at,
      })),
    });
  });

  // ---------------- governance views (07-B, D019: rendered, never exported;
  // every render audit-logged — a stolen mod token is caught by the trail) ----------------

  app.get('/api/v1/governance/feed', requireServiceToken, (c) => {
    const st = deriveState(db, cfg, now());
    const feed = st.feedView();
    audit(db, 'api-b', 'governance.render', { view: 'feed', acts: feed.acts.length, overrides: feed.overrides.length });
    return c.json(feed);
  });

  app.get('/api/v1/governance/flags', requireServiceToken, (c) => {
    const st = deriveState(db, cfg, now());
    const flags = st.flagsView();
    audit(db, 'api-b', 'governance.render', { view: 'flags', flagged: flags.sponsors.length, dormant: flags.dormant });
    return c.json(flags);
  });

  app.get('/api/v1/governance/ancestry', requireServiceToken, (c) => {
    const sub = c.req.query('sub');
    if (!sub) throw new ApiError(400, 'schema', 'sub required (handle or key id)');
    const st = deriveState(db, cfg, now());
    const view = st.ancestryView(sub);
    audit(db, 'api-b', 'governance.render', { view: 'ancestry', hh: handleHash(db, view.subject), tree: view.sole_tree.length });
    return c.json(view);
  });

  app.get('/api/v1/governance/map', requireServiceToken, (c) => {
    const st = deriveState(db, cfg, now());
    const map = st.trustMapView();
    audit(db, 'api-b', 'governance.render', { view: 'map', subjects: map.subjects.length, edges: map.edges.length });
    return c.json(map);
  });

  /**
   * POST /api/v1/governance/actions — a signed governance ACT (pause/clear/
   * seasoning) by the Owner or a Moderator. The service verifies the seal,
   * enforces the signer is a configured governor, and journals it verbatim:
   * the act itself is the transcript entry (D022), and derivation re-checks
   * governorship so a rotated config makes stale acts inert. Re-POSTing the
   * same bytes is idempotent: same seq back, `replay: true`, no new row.
   */
  app.post('/api/v1/governance/actions', requireServiceToken, (c) =>
    (async () => {
      const raw = await c.req.text();
      if (Buffer.byteLength(raw, 'utf8') > LIMITS.artifactBytes) {
        throw new ApiError(413, 'limits', `artifact exceeds ${LIMITS.artifactBytes} bytes`);
      }
      const { artifact, signer, sig } = verifyArtifact(raw, { now: now(), origin: cfg.site.origin });
      if (artifact.type !== 'message' || artifact.kind !== 'governance') {
        throw new ApiError(400, 'schema', 'expected a governance message artifact');
      }
      if (signer.kid !== cfg.owner && !cfg.moderators.includes(signer.kid)) {
        throw new ApiError(403, 'not-moderator', 'governance acts require the Owner or a configured Moderator key');
      }
      const st = deriveState(db, cfg, now());
      if (st.revokedKeyIds.has(signer.kid)) throw new ApiError(403, 'revoked', 'signing key has a published revocation');
      const canonical = canonicalText(artifact, sig);
      // Identical bytes already in the transcript: the act is the record, so
      // a re-POST says nothing new. Answer idempotently (same seq, current
      // effect) instead of appending — the journal stays the clean transcript.
      const digest = createHash('sha256').update(canonical, 'utf8').digest('hex');
      const dupe = st.gov.acts.find((a) => a.digest === digest);
      if (dupe) {
        const subject = st.resolveEntity(artifact.sub);
        return c.json({
          seq: dupe.seq,
          op: artifact.op,
          sub: subject,
          effect: { spread: st.vouchSpread(subject), override: st.overrideOf(subject) },
          replay: true,
          checkpoint: journal.latestCheckpoint(),
        });
      }
      const appended = journal.append({
        kind: 'message',
        handle: null,
        slot: null,
        signerKeyId: signer.kid,
        artifactText: canonical,
      });
      audit(db, signer.kid, 'governance.accept', { seq: appended.seq, op: artifact.op, hh: handleHash(db, artifact.sub) });
      const after = deriveState(db, cfg, now());
      const subject = after.resolveEntity(artifact.sub);
      return c.json({
        seq: appended.seq,
        op: artifact.op,
        sub: subject,
        effect: { spread: after.vouchSpread(subject), override: after.overrideOf(subject) },
        inclusion_proof: appended.inclusion_proof,
        checkpoint: appended.checkpoint,
      });
    })()
  );

  // ---------------- invites (API B: publish Owner-signed records, 07) ----------------

  /**
   * POST /api/v1/invite — body is a canonical, **Owner-signed** invite
   * artifact (created with `wotcher invite`, which holds the Owner key).
   * Service-token authenticated. The server never forges an invite: it
   * verifies the seal and that the signer is the configured Owner, then
   * journals it verbatim (05: the mailbox the server can't forge into).
   */
  app.post('/api/v1/invite', requireServiceToken, (c) =>
    (async () => {
      const raw = await c.req.text();
      if (Buffer.byteLength(raw, 'utf8') > LIMITS.artifactBytes) {
        throw new ApiError(413, 'limits', `artifact exceeds ${LIMITS.artifactBytes} bytes`);
      }
      const { artifact, signer, sig } = verifyArtifact(raw, { now: now(), origin: cfg.site.origin });
      if (artifact.type !== 'message' || artifact.kind !== 'invite') {
        throw new ApiError(400, 'schema', 'expected an invite message artifact');
      }
      if (signer.kid !== cfg.owner) {
        throw new ApiError(403, 'not-owner', 'invites must be signed by the configured Owner key');
      }
      const appended = journal.append({
        kind: 'message',
        handle: null,
        slot: null,
        signerKeyId: signer.kid,
        artifactText: canonicalText(artifact, sig),
      });
      audit(db, signer.kid, 'invite.publish', { seq: appended.seq, op: artifact.op });
      return c.json({
        seq: appended.seq,
        op: artifact.op,
        sub: artifact.sub,
        code: artifact.code,
        inclusion_proof: appended.inclusion_proof,
        checkpoint: appended.checkpoint,
      });
    })()
  );

  // ---------------- verdict (the only outward-facing fact, 07) ----------------

  /**
   * POST /api/v1/verdict {handle?, key?, origin} → signed verdict (05).
   * Service-token authenticated (middleware only). The graph is evaluated
   * fresh from signature-verified state — `exp` <= now + min(verdict.ttl,120),
   * so a config/policy flip is reflected within one verdict lifetime (T10).
   * `origin` must equal this site's origin (audience binding).
   */
  app.post('/api/v1/verdict', requireServiceToken, ipLimited, (c) =>
    (async () => {
      const body = (await c.req.json()) as { handle?: unknown; key?: unknown; origin?: unknown };
      if (typeof body.origin !== 'string') throw new ApiError(400, 'schema', 'origin required');
      if (body.origin !== cfg.site.origin) {
        throw new ApiError(400, 'origin-mismatch', 'verdict origin does not match this site');
      }
      const handle = typeof body.handle === 'string' ? normalizeHandle(body.handle) : null;
      const key = typeof body.key === 'string' ? body.key : null;
      if (!handle && !key) throw new ApiError(400, 'schema', 'provide handle or key');
      if (key && !isKeyId(key)) throw new ApiError(400, 'schema', 'key is not a wot1 key id');

      const t = now();
      const st = deriveState(db, cfg, t);
      const ev = st.evaluate();
      // resolve a key query to its bound handle, if any (the pointer is derived)
      let subjectKey = handle;
      if (!subjectKey && key) {
        for (const [h, voice] of st.current) if (voice.signerKeyId === key) { subjectKey = h; break; }
        subjectKey ??= key; // an unbound key is still a subject while keyless
      }
      const subj = subjectKey ? ev.subjects[subjectKey] : undefined;
      const allow = subj?.access ?? false;
      const level = subj?.class ?? null;
      const ttl = Math.min(cfg.verdict.ttl, VERDICT_MAX_TTL); // T10 cap
      const epoch = Number(getMeta(db, 'policy_epoch') ?? '0');
      const verdictText = signVerdict(
        {
          v: 1,
          typ: 'verdict',
          iss: serviceKey.keyId,
          aud: cfg.site.origin,
          sub: subjectKey as string,
          allow,
          level,
          policy_epoch: epoch,
          iat: t,
          exp: t + ttl,
        },
        serviceKey
      );
      audit(db, 'api-b', 'verdict', { hh: subjectKey ? handleHash(db, subjectKey) : null, allow });
      return c.json({ verdict: verdictText, allow, level, policy_epoch: epoch, ttl });
    })()
  );

  return app;
}

/** Update the pointer CACHE (journal remains truth); record key changes (D013). */
export function updatePointerCache(db: DatabaseSync, handle: string, signerKeyId: string, at: number): void {
  const prev = db.prepare('SELECT pointer_key_id FROM handles WHERE handle = ?').get(handle) as
    | { pointer_key_id: string | null }
    | undefined;
  if (!prev) {
    db.prepare(
      'INSERT INTO handles (handle, first_seen_at, pointer_key_id, pointer_changed_at) VALUES (?,?,?,?)'
    ).run(handle, at, signerKeyId, at);
  } else if (prev.pointer_key_id !== signerKeyId) {
    db.prepare(
      'UPDATE handles SET prev_pointer_key_id = pointer_key_id, pointer_key_id = ?, pointer_changed_at = ? WHERE handle = ?'
    ).run(signerKeyId, at, handle);
  }
}
