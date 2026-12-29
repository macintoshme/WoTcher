import { describe, expect, it } from 'vitest';
import { signArtifact, verifyVerdict, type KeyPair } from '@wotcher/protocol';
import { encodeGrant, mintGrant } from '../src/sessions.js';
import { harness, SITE, H, type Harness } from './helpers.js';

/**
 * Phase 2 gate: the verdict endpoint (the only outward-facing fact) and
 * Owner invites (D021) — publication, redemption, expiry, revocation.
 */

const INVITE_CODE = 'ab'.repeat(16);
const authHex = (h: Harness) => ({ authorization: `Bearer ${h.svc.serviceToken.toString('hex')}` });

function inviteRaw(key: KeyPair, sub: string, over: Record<string, unknown> = {}): string {
  return signArtifact(
    {
      v: 1,
      type: 'message',
      kind: 'invite',
      site: SITE,
      published_at: Math.floor(Date.now() / 1000),
      op: 'create',
      sub,
      code: INVITE_CODE,
      exp: Math.floor(Date.now() / 1000) + 3600,
      ...over,
    },
    key
  );
}

async function verdict(h: Harness, body: object) {
  return h.req('POST', '/api/v1/verdict', { body, headers: authHex(h) });
}

async function loginWithInvite(h: Harness, handle: string, key: KeyPair, code: string, nowAt?: number) {
  const grant = encodeGrant(
    mintGrant({ handle, origin: SITE, now: nowAt ?? Math.floor(Date.now() / 1000), ttlSeconds: 60, inviteCode: code }),
    h.svc.grantSecret
  );
  return h.req('POST', '/api/v1/session', { body: { grant, key: key.keyId } });
}

describe('POST /api/v1/verdict (service-token, 07-B)', () => {
  it('requires the service token', async () => {
    const h = await harness();
    const anon = await h.req('POST', '/api/v1/verdict', { body: { handle: H.alice, origin: SITE } });
    expect(anon.status).toBe(401);
    const wrong = await h.req('POST', '/api/v1/verdict', {
      body: { handle: H.alice, origin: SITE },
      headers: { authorization: `Bearer ${'00'.repeat(32)}` },
    });
    expect(wrong.status).toBe(401);
  });

  it('binds the audience: another site origin is refused', async () => {
    const h = await harness();
    const res = await verdict(h, { handle: H.alice, origin: 'https://evil.example.net' });
    expect(res.status).toBe(400);
    expect(res.json.error.code).toBe('origin-mismatch');
  });

  it('unknown subject gets a SIGNED allow:false verdict (not an error)', async () => {
    const h = await harness();
    const res = await verdict(h, { handle: 'nobody@example.com', origin: SITE });
    expect(res.status).toBe(200);
    expect(res.json.allow).toBe(false);
    expect(res.json.level).toBe(null);
    const v = verifyVerdict(res.json.verdict, {
      now: Math.floor(Date.now() / 1000),
      aud: SITE,
      iss: h.svc.serviceKey.keyId,
    });
    expect(v.sub).toBe('nobody@example.com');
    expect(v.allow).toBe(false);
    expect(v.exp - v.iat).toBeLessThanOrEqual(120); // T10 protocol cap
  });

  it('mirrors the graph: vouched → allow; voted-out → deny on the next verdict', async () => {
    const h = await harness();
    const owner = await h.login(H.owner, h.keys.owner);
    await h.req('PUT', '/api/v1/snapshot', {
      body: h.snapshotRaw(h.keys.owner, { [H.alice]: { level: 'trusted' } }, 0),
      token: owner,
      headers: { 'content-type': 'text/plain' },
    });
    const before = await verdict(h, { handle: H.alice, origin: SITE });
    expect(before.json).toMatchObject({ allow: true, level: 'trusted' });

    await h.req('PUT', '/api/v1/snapshot', {
      body: h.snapshotRaw(h.keys.owner, { [H.alice]: { level: 'untrusted' } }, 1),
      token: owner,
      headers: { 'content-type': 'text/plain' },
    });
    const after = await verdict(h, { handle: H.alice, origin: SITE });
    expect(after.json).toMatchObject({ allow: false, level: 'untrusted' });
  });

  it('resolves a key-id subject to its bound handle', async () => {
    const h = await harness();
    const owner = await h.login(H.owner, h.keys.owner);
    await h.req('PUT', '/api/v1/snapshot', {
      body: h.snapshotRaw(h.keys.owner, { [H.alice]: { level: 'trusted' } }, 0),
      token: owner,
      headers: { 'content-type': 'text/plain' },
    });
    const alice = await h.login(H.alice, h.keys.alice);
    await h.req('PUT', '/api/v1/snapshot', {
      body: h.snapshotRaw(h.keys.alice, {}, 0),
      token: alice,
      headers: { 'content-type': 'text/plain' },
    });
    const byKey = await verdict(h, { key: h.keys.alice.keyId, origin: SITE });
    expect(byKey.json).toMatchObject({ allow: true, level: 'trusted' });
    const v = verifyVerdict(byKey.json.verdict, {
      now: Math.floor(Date.now() / 1000),
      aud: SITE,
      iss: h.svc.serviceKey.keyId,
    });
    expect(v.sub).toBe(H.alice); // canonical subject spelling: the handle
  });

  it('the Owner is allowed by key even before publishing', async () => {
    const h = await harness();
    const res = await verdict(h, { key: h.keys.owner.keyId, origin: SITE });
    expect(res.json).toMatchObject({ allow: true, level: 'owner' });
  });

  it('rejects a body with neither handle nor key', async () => {
    const h = await harness();
    const res = await verdict(h, { origin: SITE });
    expect(res.status).toBe(400);
  });
});

describe('POST /api/v1/invite (Owner-signed records, D021)', () => {
  it('requires the service token and the Owner seal', async () => {
    const h = await harness();
    const anon = await h.req('POST', '/api/v1/invite', { body: inviteRaw(h.keys.owner, H.alice), headers: {} });
    expect(anon.status).toBe(401);

    const notOwner = await h.req('POST', '/api/v1/invite', {
      body: inviteRaw(h.keys.alice, H.alice),
      headers: authHex(h),
    });
    expect(notOwner.status).toBe(403);
    expect(notOwner.json.error.code).toBe('not-owner');
  });

  it('routes invites away from the ordinary messages path', async () => {
    const h = await harness();
    const token = await h.login(H.owner, h.keys.owner);
    const res = await h.req('POST', '/api/v1/messages', {
      body: inviteRaw(h.keys.owner, H.bob),
      token,
      headers: { 'content-type': 'text/plain' },
    });
    expect(res.status).toBe(400);
    expect(res.json.error.message).toMatch(/\/api\/v1\/invite/);
  });

  it('an invited handle is allowed at trusted while the invite stands', async () => {
    const h = await harness();
    const pub = await h.req('POST', '/api/v1/invite', {
      body: inviteRaw(h.keys.owner, 'someone@example.com'),
      headers: authHex(h),
    });
    expect(pub.status).toBe(200);
    expect(pub.json).toMatchObject({ op: 'create', sub: 'someone@example.com', code: INVITE_CODE });
    expect(pub.json.inclusion_proof).toBeTruthy();

    const res = await verdict(h, { handle: 'someone@example.com', origin: SITE });
    expect(res.json).toMatchObject({ allow: true, level: 'trusted' });
  });

  it('Owner revoke cuts the class', async () => {
    const h = await harness();
    await h.req('POST', '/api/v1/invite', {
      body: inviteRaw(h.keys.owner, 'someone@example.com'),
      headers: authHex(h),
    });
    await h.req('POST', '/api/v1/invite', {
      body: inviteRaw(h.keys.owner, 'someone@example.com', { op: 'revoke', exp: Math.floor(Date.now() / 1000) }),
      headers: authHex(h),
    });
    const res = await verdict(h, { handle: 'someone@example.com', origin: SITE });
    expect(res.json).toMatchObject({ allow: false, level: null });
  });
});

describe('invite redemption at login (D021: lifts seasoning, single-use, TTL)', () => {
  it('redeems for the addressed handle; persistence survives expiry; others cannot reuse', async () => {
    const clk = { t: Math.floor(Date.now() / 1000) };
    const h = await harness({ now: () => clk.t });
    await h.req('POST', '/api/v1/invite', {
      body: inviteRaw(h.keys.owner, 'newbie@example.com', { exp: clk.t + 3600 }),
      headers: authHex(h),
    });

    const redeem = await loginWithInvite(h, 'newbie@example.com', h.keys.bob, INVITE_CODE, clk.t);
    expect(redeem.status).toBe(200);
    expect(redeem.json.invite_redeemed).toBe(true);

    // the endorsement is persistent: even after the invite's TTL passes
    clk.t += 3600 + 60;
    const stillIn = await verdict(h, { handle: 'newbie@example.com', origin: SITE });
    expect(stillIn.json.allow).toBe(true);

    // a different handle riding the spent code gets nothing — but also no lockout
    const reuse = await loginWithInvite(h, 'other@example.com', h.keys.carol, INVITE_CODE, clk.t);
    expect(reuse.status).toBe(200);
    expect(reuse.json.invite_redeemed).toBe(false);
    const other = await verdict(h, { handle: 'other@example.com', origin: SITE });
    expect(other.json.allow).toBe(false);
  });

  it('wrong-sub handle cannot spend the code; same handle is idempotent', async () => {
    const h = await harness();
    await h.req('POST', '/api/v1/invite', {
      body: inviteRaw(h.keys.owner, H.alice),
      headers: authHex(h),
    });
    const wrong = await loginWithInvite(h, H.bob, h.keys.bob, INVITE_CODE);
    expect(wrong.json.invite_redeemed).toBe(false); // logged in fine, endorsement not moved
    const right = await loginWithInvite(h, H.alice, h.keys.alice, INVITE_CODE);
    expect(right.json.invite_redeemed).toBe(true);
    const again = await loginWithInvite(h, H.alice, h.keys.alice, INVITE_CODE);
    expect(again.json.invite_redeemed).toBe(true); // idempotent re-login, not double-spend
  });

  it('expired unredeemed invites are inert and cannot be redeemed', async () => {
    const clk = { t: Math.floor(Date.now() / 1000) };
    const h = await harness({ now: () => clk.t });
    await h.req('POST', '/api/v1/invite', {
      body: inviteRaw(h.keys.owner, 'late@example.com', { exp: clk.t + 100 }),
      headers: authHex(h),
    });
    clk.t += 200;
    const v = await verdict(h, { handle: 'late@example.com', origin: SITE });
    expect(v.json.allow).toBe(false);
    const redeem = await loginWithInvite(h, 'late@example.com', h.keys.dave, INVITE_CODE, clk.t);
    expect(redeem.status).toBe(200);
    expect(redeem.json.invite_redeemed).toBe(false);
  });

  it('redemption marks the handle seasoning-exempt (D018 knob honored)', async () => {
    const h = await harness();
    await h.req('POST', '/api/v1/invite', {
      body: inviteRaw(h.keys.owner, H.alice),
      headers: authHex(h),
    });
    await loginWithInvite(h, H.alice, h.keys.alice, INVITE_CODE);
    const exempt = h.svc.db.prepare('SELECT invite_exempt FROM handles WHERE handle = ?').get(H.alice) as
      | { invite_exempt: number }
      | undefined;
    expect(exempt?.invite_exempt).toBe(1);
  });
});
