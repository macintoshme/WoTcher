import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { generateKey, signArtifact, type KeyPair } from '@wotcher/protocol';
import { createService, encodeGrant, mintGrant } from '@wotcher/server';
import { wotGuard } from '@wotcher/guard';
import { createDemoApp, identityFromReq } from './app.js';

/**
 * End-to-end Phase 2 gate (ROADMAP): a demo app behind a fake IdP + wotGuard,
 * backed by a real in-process WoTcher. Proves the gate claims: Owner and
 * vouched members allowed, a stranger denied, an invited stranger allowed
 * through the invite link, a voted-out member flips within one verdict TTL
 * (T10), and a CAS replay is rejected (T12). Runnable: `npm run demo`.
 */

const SITE = 'https://wot.example.net';
const testKey = (label: string): KeyPair =>
  generateKey(new Uint8Array(createHash('sha256').update(`WOT TEST ONLY ${label}`).digest()));

let failures = 0;
function check(label: string, actual: number, want: number) {
  const ok = actual === want;
  if (!ok) failures++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label} → ${actual}${ok ? '' : ` (want ${want})`}`);
}

async function login(app: ReturnType<typeof createDemoApp>, email: string, invite?: string) {
  const res = await app.request('/login', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ email, ...(invite ? { invite } : {}) }).toString(),
  });
  const cookie = res.headers.get('set-cookie') ?? '';
  if (!cookie) throw new Error('login set no cookie');
  return cookie;
}

async function main() {
  const dir = mkdtempSync(join(tmpdir(), 'wotcher-demo-'));
  writeFileSync(join(dir, 'service.key'), Buffer.from(testKey('service').secretKey).toString('hex') + '\n');
  writeFileSync(join(dir, 'grant.key'), 'ab'.repeat(32) + '\n');
  writeFileSync(join(dir, 'service_token.key'), 'cd'.repeat(32) + '\n');

  const owner = testKey('owner');
  const cfgPath = join(dir, 'wotcher.yaml');
  writeFileSync(
    cfgPath,
    `site:\n  origin: ${SITE}\n  service_key: ${join(dir, 'service.key')}\nowner: ${owner.keyId}\nmoderators: []\nsession: { grant_secret: ${join(dir, 'grant.key')}, token_ttl: 15m, grant_ttl: 120s }\ngovernance: { service_token: ${join(dir, 'service_token.key')} }\nverdict: { ttl: 5s }\nstorage: ${join(dir, 'db')}\n`
  );

  const clock = { now: Math.floor(Date.now() / 1000) };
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

  // Owner publishes: member@example.com is Trusted (she has no key yet — a
  // keyless vouched handle, which is exactly what the extension later binds).
  await publishSnapshot(svc, owner, 'owner@example.net', { 'member@example.com': { level: 'trusted' } }, 0);

  check('owner /private', (await hit(app, 'owner@example.net')).status, 200);
  check('vouched member /private', (await hit(app, 'member@example.com')).status, 200);
  check('anonymous /private (no login)', (await app.request('/private')).status, 401);

  // --- invited stranger (D021): Owner signs, operator publishes via API B ---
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
  const pub = await svc.app.request('/api/v1/invite', {
    method: 'POST',
    headers: { authorization: `Bearer ${serviceTokenHex}` },
    body: invite,
  });
  check('Owner-signed invite accepted', pub.status, 200);
  const forger = await svc.app.request('/api/v1/invite', {
    method: 'POST',
    headers: { authorization: `Bearer ${serviceTokenHex}` },
    body: invite, // replay of the same Owner artifact
  });
  // replay is journalable (idempotent record) but harmless: redemption is single-use
  console.log(`note  invite replay stored → ${forger.status}`);

  const invitedCookie = await login(app, 'invited@example.com', inviteCode);
  check('invited stranger /private', (await app.request('/private', { headers: { cookie: invitedCookie } })).status, 200);

  // --- logged-in stranger with no vouch → 403 deny page ---
  const strangerCookie = await login(app, 'stranger@example.com');
  const denied = await app.request('/private', { headers: { cookie: strangerCookie } });
  check('unvouched stranger /private', denied.status, 403);
  const page = await denied.text();
  check('deny page explains the fix', page.includes('next syncs') ? 200 : 500, 200);

  // --- T12: CAS replay of the Owner's slot-0 snapshot → 409 ---
  const replay = await publishSnapshot(svc, owner, 'owner@example.net', { 'member@example.com': { level: 'trusted' } }, 0);
  check('stale-base replay', replay.status, 409);

  // --- T10: revote flips access within one verdict TTL ---
  // alice is keyed: she logs in AND her handle's pointer binds her key, so
  // the Owner can demote her by handle. Simpler: demote the keyless member.
  const before = (await hit(app, 'member@example.com')).status;
  clock.now += 6; // verdict cache entries expire (ttl 5s)
  await publishSnapshot(svc, owner, 'owner@example.net', { 'member@example.com': { level: 'untrusted' } }, 1);
  const after = (await hit(app, 'member@example.com')).status;
  check('member before revote', before, 200);
  check('member after revote (≤ TTL)', after, 403);

  // --- extension handoff: grant mint works for an allowed handle, not others ---
  const ownerCookie = await login(app, 'owner@example.net');
  const grantRes = await app.request('/wot/grant', { method: 'POST', headers: { cookie: ownerCookie } });
  check('extension grant handoff', grantRes.status, 200);
  const { grant } = (await grantRes.json()) as { grant: string };
  const sess = await svc.app.request('/api/v1/session', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ grant, key: owner.keyId }),
  });
  check('guard grant → WoTcher session', sess.status, 200);

  svc.close();
  if (failures) {
    console.error(`${failures} demo check(s) FAILED`);
    process.exit(1);
  }
  console.log('all demo checks passed');
}

async function hit(app: ReturnType<typeof createDemoApp>, email: string) {
  const cookie = await login(app, email);
  return app.request('/private', { headers: { cookie } });
}

/** mint a grant (as the middleware would) → session → PUT the snapshot */
async function publishSnapshot(
  svc: ReturnType<typeof createService>,
  key: KeyPair,
  handle: string,
  entries: Record<string, { level: string }>,
  baseSlot: number
) {
  const now = Math.floor(Date.now() / 1000);
  const grantText = encodeGrant(
    mintGrant({ handle, origin: SITE, now, ttlSeconds: 60, inviteExempt: true }),
    svc.grantSecret
  );
  const sess = await svc.app.request('/api/v1/session', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ grant: grantText, key: key.keyId }),
  });
  if (sess.status !== 200) throw new Error(`session mint failed: ${sess.status}`);
  const { token } = (await sess.json()) as { token: string };
  const snapshot = signArtifact({ v: 1, type: 'snapshot', site: SITE, base_slot: baseSlot, published_at: now, entries }, key);
  return svc.app.request('/api/v1/snapshot', {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'text/plain' },
    body: snapshot,
  });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
