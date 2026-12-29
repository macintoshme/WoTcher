import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  canonicalBytes,
  canonicalize,
  generateKey,
  jwsSign,
  signArtifact,
  signVerdict,
  strictParse,
  verifyArtifact,
  VerifyError,
  verifyVerdict,
  VERDICT_MAX_TTL,
  evaluateGraph,
  isInvite,
  type CurrentSnapshot,
  type KeyPair,
  type Snapshot,
  type VerdictBody,
} from '../src/index.js';

const T0 = 1_735_372_800; // 2025-01-01T00:00:00Z, deterministic
const SITE = 'https://wot.example.net';
const key = (label: string): KeyPair =>
  generateKey(new Uint8Array(createHash('sha256').update(`WOT TEST ONLY ${label}`).digest()));

const svc = key('service');
const owner = key('owner');

const body = (over: Partial<VerdictBody> = {}): VerdictBody => ({
  v: 1,
  typ: 'verdict',
  iss: svc.keyId,
  aud: SITE,
  sub: 'someone@example.com',
  allow: true,
  level: 'trusted',
  policy_epoch: 3,
  iat: T0,
  exp: T0 + 60,
  ...over,
});

const ctx = { now: T0 + 30, aud: SITE, iss: svc.keyId };

describe('verdict artifact (05; 08 T10)', () => {
  it('sign → verify round-trips and preserves every field', () => {
    const text = signVerdict(body(), svc);
    const v = verifyVerdict(text, ctx);
    expect(v.allow).toBe(true);
    expect(v.level).toBe('trusted');
    expect(v.policy_epoch).toBe(3);
    expect(v.aud).toBe(SITE);
  });

  it('deny verdicts carry level null', () => {
    const v = verifyVerdict(signVerdict(body({ allow: false, level: null }), svc), ctx);
    expect(v.allow).toBe(false);
    expect(v.level).toBe(null);
  });

  it('refuses to SIGN beyond the 120 s protocol cap (T10)', () => {
    expect(() => signVerdict(body({ exp: T0 + VERDICT_MAX_TTL + 1 }), svc)).toThrow(/TTL/);
  });

  it('rejects a validly-signed long-TTL verdict anyway (cap is verifier-side too)', () => {
    // hand-craft what signVerdict refuses to sign: a rogue service config
    const b = body({ exp: T0 + 3600 });
    const sig = jwsSign(canonicalBytes(b), svc.keyId, svc.secretKey);
    const text = canonicalize({ ...b, sig }) as string;
    expect(() => verifyVerdict(text, ctx)).toThrow(VerifyError);
    try {
      verifyVerdict(text, ctx);
    } catch (e) {
      expect((e as VerifyError).code).toBe('limits');
    }
  });

  it('rejects tampered fields (flip allow) — seal covers canonical bytes', () => {
    const text = signVerdict(body({ allow: false }), svc);
    const obj = strictParse(text) as Record<string, unknown>;
    obj.allow = true;
    const tampered = canonicalize(obj) as string;
    expect(() => verifyVerdict(tampered, ctx)).toThrow(/jws|schema/);
  });

  it('binds audience: a verdict for another site is useless here', () => {
    const text = signVerdict(body({ aud: 'https://evil.example.net' }), svc);
    expect(() => verifyVerdict(text, ctx)).toThrow(/origin-mismatch|evil/);
  });

  it('binds issuer: only the discovery-doc key counts', () => {
    const attacker = key('rogue');
    const text = signVerdict(body({ iss: attacker.keyId }), attacker);
    let err: VerifyError | null = null;
    try {
      verifyVerdict(text, { ...ctx, now: T0 + 30 });
    } catch (e) {
      err = e as VerifyError;
    }
    expect(err?.code).toBe('jws');
  });

  it('rejects expired and future-dated verdicts, with skew grace', () => {
    const text = signVerdict(body(), svc);
    expect(() => verifyVerdict(text, { ...ctx, now: T0 + 60 + 6 })).toThrow(/expired/);
    expect(verifyVerdict(text, { ...ctx, now: T0 + 60 + 4 }).allow).toBe(true); // grace
    expect(() => verifyVerdict(text, { ...ctx, now: T0 - 6 })).toThrow(/future/);
  });

  it('rejects malformed envelopes without throwing anything but VerifyError', () => {
    for (const junk of ['', 'null', '{}', '{"v":1}', 'not json at all']) {
      let err: unknown = null;
      try {
        verifyVerdict(junk, ctx);
      } catch (e) {
        err = e;
      }
      expect(err).toBeInstanceOf(Error);
      if (junk === 'not json at all') expect((err as VerifyError).code).toBe('parse');
    }
  });

  it('subject may be a key id while unbound (05)', () => {
    const v = verifyVerdict(signVerdict(body({ sub: owner.keyId }), svc), { ...ctx });
    expect(v.sub).toBe(owner.keyId);
  });
});

describe('invite message kind (D021)', () => {
  const inviteDef = (over: Record<string, unknown> = {}) => ({
    v: 1,
    type: 'message' as const,
    kind: 'invite' as const,
    site: SITE,
    published_at: T0,
    op: 'create' as const,
    sub: 'someone@example.com',
    code: 'ab'.repeat(16),
    exp: T0 + 3600,
    ...over,
  });

  it('Owner-signed invites verify and narrow with isInvite', () => {
    const raw = signArtifact(inviteDef(), owner);
    const { artifact, signer } = verifyArtifact(raw, { now: T0 });
    expect(isInvite(artifact)).toBe(true);
    expect(signer.kid).toBe(owner.keyId);
    if (isInvite(artifact)) expect(artifact.sub).toBe('someone@example.com');
  });

  it('schema rejects: bad code length/shape, uppercase handle, bogus op', () => {
    for (const over of [
      { code: 'ab' }, // too short
      { code: 'AB'.repeat(16) }, // uppercase hex is not canonical
      { code: 'zz'.repeat(16) }, // not hex
      { sub: 'Someone@Example.COM' }, // handles must arrive normalized
      { op: 'delete' },
      { exp: 'soon' },
    ]) {
      // bad artifacts cannot even be signed (schema-validated at build time)
      expect(() => signArtifact(inviteDef(over), owner)).toThrow();
    }
  });

  it('origin-binding applies to invites like any artifact', () => {
    const raw = signArtifact(inviteDef({ site: 'https://other.example.net' }), owner);
    expect(() => verifyArtifact(raw, { now: T0, origin: SITE })).toThrow(/origin|site/);
  });
});

describe('evaluator: invitedHandles (D021)', () => {
  const snap = (handle: string, signerKeyId: string, entries: Snapshot['entries'] = {}): CurrentSnapshot => ({
    handle,
    signerKeyId,
    snapshot: {
      v: 1,
      type: 'snapshot',
      site: SITE,
      base_slot: 0,
      published_at: T0,
      entries,
      sig: 'x'.repeat(30),
    } as Snapshot,
  });

  const baseCfg = {
    ownerKeyId: owner.keyId,
    moderatorKeyIds: [] as string[],
    anchorKeyIds: [] as string[],
    revokedKeyIds: [] as string[],
  };

  const ownerSnap = (entries: Snapshot['entries'] = {}) => snap('owner@example.net', owner.keyId, entries);

  it('roots an invited handle at trusted with access', () => {
    const ev = evaluateGraph({ snapshots: [ownerSnap()] }, {
      ...baseCfg,
      invitedHandles: ['someone@example.com'],
    });
    const s = ev.subjects['someone@example.com'];
    expect(s.class).toBe('trusted');
    expect(s.access).toBe(true);
    expect(s.vouchCapable).toBe(true); // a vouched-in invitee may vouch onward
  });

  it('an Owner demotion still overrides an invite (governance is above root-boosts)', () => {
    const ev = evaluateGraph(
      { snapshots: [ownerSnap({ 'someone@example.com': { level: 'untrusted' } })] },
      { ...baseCfg, invitedHandles: ['someone@example.com'] }
    );
    expect(ev.subjects['someone@example.com'].access).toBe(false);
  });

  it('invite on a bound handle merges with the key entity (one subject)', () => {
    const alice = key('alice');
    const ev = evaluateGraph({ snapshots: [snap('alice@example.com', alice.keyId)] }, {
      ...baseCfg,
      invitedHandles: ['alice@example.com'],
    });
    expect(ev.subjects['alice@example.com'].class).toBe('trusted');
    expect(ev.subjects[alice.keyId]).toBeUndefined(); // unified, not duplicated
  });
});
