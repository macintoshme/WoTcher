import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { generateKey, signArtifact, type KeyPair } from '@wotcher/protocol';
import { createService, encodeGrant, mintGrant } from '@wotcher/server';
import { wotGuard } from '@wotcher/guard';
import { createDemoApp, identityFromReq } from '../src/app.js';

/**
 * Phase 2 end-to-end gate (ROADMAP): demo app behind a fake IdP + wotGuard,
 * backed by a real in-process WoTcher. `src/demo.ts` is the narrated version
 * of exactly these assertions.
 */

const SITE = 'https://wot.example.net';
const testKey = (label: string): KeyPair =>
  generateKey(new Uint8Array(createHash('sha256').update(`WOT TEST ONLY ${label}`).digest()));

async function boot() {
  const dir = mkdtempSync(join(tmpdir(), 'wotcher-e2e-'));
  writeFileSync(join(dir, 'service.key'), Buffer.from(testKey('service').secretKey).toString('hex') + '\n');
  writeFileSync(join(dir, 'grant.key'), 'ab'.repeat(32) + '\n');
  writeFileSync(join(dir, 'service_token.key'), 'cd'.repeat(32) + '\n');

  const owner = testKey('owner');
  const clock = { now: Math.floor(Date.now() / 1000) };
  const cfgPath = join(dir, 'wotcher.yaml');
  writeFileSync(
    cfgPath,
    `site:\n  origin: ${SITE}\n  service_key: ${join(dir, 'service.key')}\nowner: ${owner.keyId}\nmoderators: []\nsession: { grant_secret: ${join(dir, 'grant.key')}, token_ttl: 15m, grant_ttl: 120s }\ngovernance: { service_token: ${join(dir, 'service_token.key')} }\nverdict: { ttl: 5s }\nstorage: ${join(dir, 'db')}\n`
  );
  const svc = createService(cfgPath, { log: () => {}, now: () => clock.now });
  const serviceTokenHex = svc.serviceToken.toString('hex');
  const guard = wotGuard({
    woTcher: SITE,
    origin: SITE,
    serviceToken: serviceTokenHex,
    grantSecret: svc.grantSecret.toString('hex'),
    identity: (req) => identityFromReq(req),
    now: () => clock.now,
    fetchImpl: (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      return Promise.resolve(svc.app.request(url.slice(SITE.length) || '/', init));
    },
  });
  const app = createDemoApp({ guard });

  async function login(email: string, invite?: string) {
    const res = await app.request('/login', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ email, ...(invite ? { invite } : {}) }).toString(),
    });
    const cookie = res.headers.get('set-cookie');
    if (!cookie) throw new Error('login set no cookie');
    return cookie;
  }
  async function hit(email: string, invite?: string) {
    const cookie = await login(email, invite);
    return app.request('/private', { headers: { cookie } });
  }
  async function publish(entries: Record<string, { level: string }>, baseSlot: number) {
    const now = clock.now;
    const grant = encodeGrant(
      mintGrant({ handle: 'owner@example.net', origin: SITE, now, ttlSeconds: 60, inviteExempt: true }),
      svc.grantSecret
    );
    const sess = await svc.app.request('/api/v1/session', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ grant, key: owner.keyId }),
    });
    const { token } = (await sess.json()) as { token: string };
    return svc.app.request('/api/v1/snapshot', {
      method: 'PUT',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'text/plain' },
      body: signArtifact({ v: 1, type: 'snapshot', site: SITE, base_slot: baseSlot, published_at: now, entries }, owner),
    });
  }

  return { svc, app, owner, clock, serviceTokenHex, login, hit, publish };
}

describe('demo app end-to-end (Phase 2 gate)', () => {
  it('allows Owner/vouched/invited, denies strangers, flips within TTL, replays 409', async () => {
    const { svc, app, owner, clock, serviceTokenHex, login, hit, publish } = await boot();
    try {
      await publish({ 'member@example.com': { level: 'trusted' } }, 0);

      expect((await hit('owner@example.net')).status).toBe(200);
      expect((await hit('member@example.com')).status).toBe(200);
      expect((await app.request('/private')).status).toBe(401); // no login at all

      // Owner invite admits a stranger through the invite link
      const inviteCode = 'a1'.repeat(16);
      const invite = signArtifact(
        {
          v: 1,
          type: 'message',
          kind: 'invite',
          site: SITE,
          published_at: clock.now,
          op: 'create',
          sub: 'invited@example.com',
          code: inviteCode,
          exp: clock.now + 3600,
        },
        owner
      );
      expect(
        (
          await svc.app.request('/api/v1/invite', {
            method: 'POST',
            headers: { authorization: `Bearer ${serviceTokenHex}` },
            body: invite,
          })
        ).status
      ).toBe(200);
      expect((await hit('invited@example.com', inviteCode)).status).toBe(200);

      // unvouched but logged in → deny page with the pull-based-publishing copy
      const denied = await hit('stranger@example.com');
      expect(denied.status).toBe(403);
      expect(await denied.text()).toMatch(/next syncs/);

      // T12: stale-base CAS replay is rejected
      expect((await publish({ 'member@example.com': { level: 'trusted' } }, 0)).status).toBe(409);

      // T10: a revote flips access within one verdict TTL (5 s here)
      expect((await hit('member@example.com')).status).toBe(200);
      clock.now += 6;
      await publish({ 'member@example.com': { level: 'untrusted' } }, 1);
      expect((await hit('member@example.com')).status).toBe(403);

      // extension handoff: guard grant exchanges for a WoTcher session
      const cookie = await login('owner@example.net');
      const grantRes = await app.request('/wot/grant', { method: 'POST', headers: { cookie } });
      expect(grantRes.status).toBe(200);
      const { grant } = (await grantRes.json()) as { grant: string };
      const sess = await svc.app.request('/api/v1/session', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ grant, key: owner.keyId }),
      });
      expect(sess.status).toBe(200);
    } finally {
      svc.close();
    }
  });
});
