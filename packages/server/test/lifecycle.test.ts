import { describe, expect, it } from 'vitest';
import { createHash, createHmac } from 'node:crypto';
import { canonicalize, signArtifact, verifyArtifact, generateKey } from '@wotcher/protocol';
import { H, SITE, canonicalText, harness } from './helpers.js';
import { leafHash, merkleVerify } from '../src/merkle.js';
import { verifyCheckpoint } from '../src/checkpoint.js';
import { encodeGrant, mintGrant } from '../src/sessions.js';

 
const j = (r: { json: unknown }) => r.json as Record<string, any>;

describe('discovery + config wiring', () => {
  it('serves the discovery doc with service identity and policy epoch', async () => {
    const t = await harness();
    const r = await t.req('GET', '/.well-known/wotcher');
    expect(r.status).toBe(200);
    expect(j(r).origin).toBe(SITE);
    expect(j(r).service_key_id.startsWith('wot1')).toBe(true);
    expect(j(r).policy_epoch).toBe(1);
    t.svc.close();
  });
});

describe('session lifecycle (02/07-A)', () => {
  it('grant → token → rotate; reuse revokes the chain; grants are single-use', async () => {
    const t = await harness();
    const token = await t.login(H.alice, t.keys.alice);

    // the very same grant cannot be redeemed twice (08 T9)
    const grant = encodeGrant(
      mintGrant({ handle: H.alice, origin: SITE, now: Math.floor(Date.now() / 1000), ttlSeconds: 60 }),
      t.svc.grantSecret
    );
    await t.req('POST', '/api/v1/session', { body: { grant, key: t.keys.alice.keyId } }); // 1st use
    const reuse = await t.req('POST', '/api/v1/session', { body: { grant, key: t.keys.alice.keyId } });
    expect(reuse.status).toBe(401);
    expect(j(reuse).error.code).toBe('grant-used');

    // rotate: refresh_cap = 2 in the test config
    const rot1 = await t.req('POST', '/api/v1/session/rotate', { body: { token } });
    expect(rot1.status).toBe(200);
    const rot2 = await t.req('POST', '/api/v1/session/rotate', { body: { token: j(rot1).token } });
    expect(rot2.status).toBe(200);
    const rot3 = await t.req('POST', '/api/v1/session/rotate', { body: { token: j(rot2).token } });
    expect(rot3.status).toBe(401);
    expect(j(rot3).error.code).toBe('cap-reached');

    // replaying a spent token burns the chain (02: reuse → chain revocation)
    const replay = await t.req('POST', '/api/v1/session/rotate', { body: { token } });
    expect(replay.status).toBe(401);
    expect(j(replay).error.code).toBe('reuse');
    const dead = await t.req('POST', '/api/v1/session/rotate', { body: { token: j(rot2).token } });
    expect(j(dead).error.code).toBe('revoked');
    t.svc.close();
  });

  it('rejects bad grants: foreign origin, expired, wrong HMAC, missing email_verified', async () => {
    const t = await harness();
    const now = Math.floor(Date.now() / 1000);

    const foreign = encodeGrant(mintGrant({ handle: H.alice, origin: 'https://evil.example.net', now, ttlSeconds: 60 }), t.svc.grantSecret);
    expect((await t.req('POST', '/api/v1/session', { body: { grant: foreign, key: t.keys.alice.keyId } })).status).toBe(401);

    const expired = encodeGrant(mintGrant({ handle: H.alice, origin: SITE, now: now - 120, ttlSeconds: 60 }), t.svc.grantSecret);
    const e = await t.req('POST', '/api/v1/session', { body: { grant: expired, key: t.keys.alice.keyId } });
    expect(e.status).toBe(401);
    expect(j(e).error.code).toBe('grant-expired');

    const [goodBody] = encodeGrant(mintGrant({ handle: H.alice, origin: SITE, now, ttlSeconds: 60 }), t.svc.grantSecret).split('.');
    const forgedMac = `${goodBody}.${'A'.repeat(43)}`;
    expect((await t.req('POST', '/api/v1/session', { body: { grant: forgedMac, key: t.keys.alice.keyId } })).status).toBe(401);

    // properly HMAC'd but WITHOUT email_verified — the strict schema must
    // reject: unverified assertions can never mint handles (08 T9)
    const unverified = {
      v: 1,
      typ: 'grant',
      handle: H.alice,
      origin: SITE,
      iat: now,
      exp: now + 60,
      jti: 'deadbeefdeadbeef',
    };
    const body = Buffer.from(canonicalize(unverified)!, 'utf8').toString('base64url');
    const mac = createHmac('sha256', t.svc.grantSecret).update(body).digest('base64url');
    const r = await t.req('POST', '/api/v1/session', { body: { grant: `${body}.${mac}`, key: t.keys.alice.keyId } });
    expect(r.status).toBe(401);
    expect(j(r).error.code).toBe('bad-grant');
    t.svc.close();
  });
});

describe('snapshot sync (05: CAS + journal + checkpoints)', () => {
  it('publish → CAS slot 1; stale → 409 + current; merge → slot 2; audit reads', async () => {
    const t = await harness();
    const ownerToken = await t.login(H.owner, t.keys.owner);

    const empty = await t.req('GET', '/api/v1/snapshot', { token: ownerToken });
    expect(j(empty).slot).toBe(0);
    expect(j(empty).snapshot).toBeNull();
    expect(j(empty).vouch_spread.state).toBe('active'); // invite-exempt (owner)

    const snap1 = t.snapshotRaw(t.keys.owner, { [H.alice]: { level: 'trusted' } }, 0);
    const put1 = await t.req('PUT', '/api/v1/snapshot', { token: ownerToken, body: snap1 });
    expect(put1.status).toBe(200);
    expect(j(put1).slot).toBe(1);
    const { inclusion_proof, checkpoint } = j(put1);

    // the client-side audit path: proof verifies against the sealed checkpoint
    const disc = await t.req('GET', '/.well-known/wotcher');
    const cp = verifyCheckpoint(checkpoint, j(disc).service_key_id);
    expect(cp.size).toBe(inclusion_proof.size);
    const artifactHash = createHash('sha256').update(canonicalText(snap1), 'utf8').digest('hex');
    expect(
      merkleVerify(
        leafHash(inclusion_proof.index, artifactHash),
        inclusion_proof.path,
        inclusion_proof.index,
        inclusion_proof.size,
        cp.root
      )
    ).toBe(true);

    // stale CAS: same base again → 409 + the current state for re-merge
    const put1b = await t.req('PUT', '/api/v1/snapshot', { token: ownerToken, body: snap1 });
    expect(put1b.status).toBe(409);
    expect(j(put1b).error.code).toBe('slot-stale');
    expect(j(put1b).error.current_slot).toBe(1);
    verifyArtifact(j(put1b).error.current_snapshot, { now: Math.floor(Date.now() / 1000), origin: SITE });

    // future slot claim → policy reject
    const future = t.snapshotRaw(t.keys.owner, {}, 5);
    expect((await t.req('PUT', '/api/v1/snapshot', { token: ownerToken, body: future })).status).toBe(400);

    // proper merge → slot 2; history shows both versions
    const snap2 = t.snapshotRaw(
      t.keys.owner,
      { [H.alice]: { level: 'trusted' }, [H.bob]: { level: 'poor-judgement' } },
      1
    );
    const put2 = await t.req('PUT', '/api/v1/snapshot', { token: ownerToken, body: snap2 });
    expect(j(put2).slot).toBe(2);
    const hist = await t.req('GET', '/api/v1/snapshot?history=1', { token: ownerToken });
    expect(j(hist).slot).toBe(2);
    expect(j(hist).history.map((h: { slot: number }) => h.slot)).toEqual([1, 2]);
    t.svc.close();
  });

  it('rejects wrong-origin seals, revoked keys at ingest; unrevoked keys unaffected', async () => {
    const t = await harness();
    const aliceToken = await t.login(H.alice, t.keys.alice);
    const bobToken = await t.login(H.bob, t.keys.bob);

    const foreign = t.snapshotRaw(t.keys.alice, {}, 0, { site: 'https://elsewhere.example.org' });
    expect((await t.req('PUT', '/api/v1/snapshot', { token: aliceToken, body: foreign })).status).toBe(400);

    // alice revokes her own key → future writes with it are refused (05)
    const revoke = signArtifact(
      {
        v: 1,
        type: 'message',
        kind: 'revocation',
        site: SITE,
        published_at: Math.floor(Date.now() / 1000),
        target: t.keys.alice.keyId,
        reason: 'TEST ONLY rotating away',
      },
      t.keys.alice
    );
    expect((await t.req('POST', '/api/v1/messages', { token: aliceToken, body: revoke })).status).toBe(200);
    const after = await t.req('PUT', '/api/v1/snapshot', {
      token: aliceToken,
      body: t.snapshotRaw(t.keys.alice, {}, 0),
    });
    expect(after.status).toBe(403);
    expect(j(after).error.code).toBe('revoked');
    // bob, unrevoked, unaffected
    expect(
      (await t.req('PUT', '/api/v1/snapshot', { token: bobToken, body: t.snapshotRaw(t.keys.bob, {}, 0) })).status
    ).toBe(200);
    t.svc.close();
  });

  it('the handle comes from the session, never the artifact (05: no handle field)', async () => {
    const t = await harness();
    const aliceToken = await t.login(H.alice, t.keys.alice);
    const sneaky = JSON.stringify({ ...JSON.parse(t.snapshotRaw(t.keys.alice, {}, 0)), handle: H.owner });
    const r = await t.req('PUT', '/api/v1/snapshot', { token: aliceToken, body: sneaky });
    expect(r.status).toBe(400);
    expect(j(r).error.code).toBe('schema');
    t.svc.close();
  });
});

describe('messages + governance read path', () => {
  it('reports ingest with per-reporter limits and surface on API B only', async () => {
    const t = await harness();
    const aliceToken = await t.login(H.alice, t.keys.alice);
    const bobToken = await t.login(H.bob, t.keys.bob);

    const mk = (key: Parameters<typeof signArtifact>[1], reason: string) =>
      signArtifact(
        {
          v: 1,
          type: 'message',
          kind: 'report',
          site: SITE,
          published_at: Math.floor(Date.now() / 1000),
          sub: H.dave,
          reason,
        },
        key
      );

    expect((await t.req('POST', '/api/v1/messages', { token: aliceToken, body: mk(t.keys.alice, 'first') })).status).toBe(200);
    expect((await t.req('POST', '/api/v1/messages', { token: bobToken, body: mk(t.keys.bob, 'from bob') })).status).toBe(200);
    expect((await t.req('POST', '/api/v1/messages', { token: aliceToken, body: mk(t.keys.alice, 'third') })).status).toBe(200);
    const limited = await t.req('POST', '/api/v1/messages', { token: aliceToken, body: mk(t.keys.alice, 'fourth') });
    expect(limited.status).toBe(429); // per-window cap = 2 in the test config

    const noAuth = await t.req('GET', '/api/v1/governance/reports');
    expect(noAuth.status).toBe(401);
    const b = await t.req('GET', '/api/v1/governance/reports', {
      headers: { authorization: `Bearer ${t.svc.serviceToken.toString('hex')}` },
    });
    expect(b.status).toBe(200);
    expect(j(b).reports.length).toBe(3);
    expect(j(b).reports[0].reporter_key_id).toBeDefined();
    t.svc.close();
  });

  it('key-change events surface on the mod read path (T13/D013): new key accepted, loudly recorded', async () => {
    const t = await harness();
    const aliceToken = await t.login(H.alice, t.keys.alice);
    expect(
      (await t.req('PUT', '/api/v1/snapshot', { token: aliceToken, body: t.snapshotRaw(t.keys.alice, {}, 0) })).status
    ).toBe(200);

    // credential theft scenario (D010: write path indifferent): a thief with
    // alice's login publishes with a fresh key — accepted, no gate…
    const thiefKey = generateKey();
    const stolenSession = await t.login(H.alice, thiefKey);
    expect(
      (await t.req('PUT', '/api/v1/snapshot', { token: stolenSession, body: t.snapshotRaw(thiefKey, {}, 1) })).status
    ).toBe(200);

    // …and the pointer flip surfaces on the moderator read-path query (D013)
    const kc = await t.req('GET', '/api/v1/governance/key-changes', {
      headers: { authorization: `Bearer ${t.svc.serviceToken.toString('hex')}` },
    });
    expect(kc.status).toBe(200);
    expect(j(kc).key_changes).toHaveLength(1);
    expect(j(kc).key_changes[0]).toMatchObject({ handle: H.alice, from: t.keys.alice.keyId, to: thiefKey.keyId });
    t.svc.close();
  });
});
