import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { generateKey, signArtifact } from '@wotcher/protocol';
import { createService, encodeGrant, mintGrant } from '@wotcher/server';
import { wotGuard } from '@wotcher/guard';
import { createDemoApp, identityFromReq } from './app.js';

/**
 * E2E fixture site (ROADMAP Phase-3 gate): the SAME demo app + wotGuard +
 * real WoTcher service from demo.ts, but served over REAL HTTPS so a real
 * browser exercises the production wire — cookie logins, the credentialed
 * /.well-known/wotcher probe, and the same-origin /wot/grant handoff.
 *
 * Everything is TEST ONLY: a self-signed certificate for wot.test generated
 * on the fly, deterministic seed keys (demo.ts's testKey), a scratch state
 * dir. The browser silences the cert (ignoreHTTPSErrors); this process
 * silences it too because the guard's own verdict fetch hits our own
 * self-signed origin (the one leg where TLS is a fixture, not a protocol).
 *
 * Usage: node dist/e2e-site.js --origin https://wot.test:8443 \
 *          --state /tmp/wot-e2e --verdict-ttl 3s --out info.json
 * Prints `READY <origin>` once listening. Seeds: Owner keyed in config and
 * slot 0 vouches `alice@example.test` and `dave@example.test` Trusted (they
 * pass the guard and can mint extension grants); `bob@example.test` is
 * seeded-but-unvouched — the browser tests make him allowed by having a
 * real extension publish a snapshot that vouches for him, then locked out
 * by unsharing. `erin`/`frank` are nobody's business until a snapshot says
 * otherwise. All handles use the reserved `.test` TLD (RFC 2606).
 */

// self-signed fixture cert — see header comment
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const ORIGIN = arg('origin', 'https://wot.test:8443');
const STATE = arg('state', '/tmp/wot-e2e');
const VERDICT_TTL = arg('verdict-ttl', '5s'); // 5s is the config floor — the fastest lockout the protocol allows
const SEASONING = arg('seasoning', '0s');
// The gate scenario (ROADMAP Phase 3) is about the CONSENT→PUBLISH→VERDICT
// round trip, so vouch spread is switched off here. Seasoning's own
// semantics (168h default, invite exemption, pause) are covered by the
// WoTcher test suite and surfaced by WoTched's UI; a browser test that
// waited 7 days would test the calendar, not the wire.
const OUT = arg('out', join(STATE, 'info.json'));
const { port } = new URL(ORIGIN);
const HOST = new URL(ORIGIN).hostname;

mkdirSync(STATE, { recursive: true });

const testKey = (label: string): ReturnType<typeof generateKey> => {
  // deterministic TEST-ONLY seeds, same recipe as demo.ts
  const seed = new TextEncoder().encode(`WOT E2E TEST ONLY ${label}`);
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) bytes[i] = seed[i % seed.length] ^ (i * 31);
  return generateKey(bytes);
};

// ---- TLS: self-signed cert for the fixture hostname (openssl) --------------
const keyPath = join(STATE, 'tls.key');
const certPath = join(STATE, 'tls.crt');
if (!existsSync(certPath)) {
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', keyPath, '-out', certPath, '-days', '3',
    '-subj', `/CN=${HOST}`,
    '-addext', `subjectAltName=DNS:${HOST},DNS:wot.test,DNS:wot2.test,IP:127.0.0.1`,
  ], { stdio: 'pipe' });
}

// ---- keys + config (TEST ONLY material lives only in the scratch dir) ------
const serviceKey = testKey('service');
writeFileSync(join(STATE, 'service.key'), Buffer.from(serviceKey.secretKey).toString('hex') + '\n');
writeFileSync(join(STATE, 'grant.key'), 'ab'.repeat(32) + '\n');
writeFileSync(join(STATE, 'service_token.key'), 'cd'.repeat(32) + '\n');
const owner = testKey('owner');
const cfgPath = join(STATE, 'wotcher.yaml');
writeFileSync(
  cfgPath,
  `site:\n  origin: ${ORIGIN}\n  service_key: ${join(STATE, 'service.key')}\nowner: ${owner.keyId}\nmoderators: []\npolicy: { seasoning: { delay: ${SEASONING} } }\nsession: { grant_secret: ${join(STATE, 'grant.key')}, token_ttl: 15m, grant_ttl: 120s }\ngovernance: { service_token: ${join(STATE, 'service_token.key')} }\nverdict: { ttl: ${VERDICT_TTL} }\nstorage: ${join(STATE, 'db')}\n`
);

const svc = createService(cfgPath, { log: () => {} });
const serviceTokenHex = svc.serviceToken.toString('hex');

const guard = wotGuard({
  woTcher: ORIGIN,
  origin: ORIGIN,
  serviceToken: serviceTokenHex,
  grantSecret: svc.grantSecret.toString('hex'),
  identity: identityFromReq,
  // The guard talks to the WoTcher over the SAME public HTTPS origin a
  // production deployment uses — that leg is part of the test now. The one
  // fixture concession is name resolution: this maps the scratch hostname
  // to loopback exactly like Chrome's --host-resolver-rules does for the
  // browser, so no /etc/hosts entry is needed anywhere.
  fetchImpl: (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof Request ? input.url : input.toString();
    return fetch(url.replace(`://${HOST}:`, '://127.0.0.1:'), init);
  },
});
const demo = createDemoApp({ guard });

// ---- seed: Owner vouches alice (the extension user) at slot 0 --------------
async function publishSnapshot(handle: string, entries: Record<string, { level: string }>, baseSlot: number) {
  const now = Math.floor(Date.now() / 1000);
  const grantText = encodeGrant(mintGrant({ handle, origin: ORIGIN, now, ttlSeconds: 60, inviteExempt: true }), svc.grantSecret);
  const sess = await svc.app.request('/api/v1/session', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ grant: grantText, key: owner.keyId }),
  });
  if (sess.status !== 200) throw new Error(`seed session failed: ${sess.status}`);
  const { token } = (await sess.json()) as { token: string };
  const snapshot = signArtifact(
    { v: 1, type: 'snapshot', site: ORIGIN, base_slot: baseSlot, published_at: now, entries },
    owner
  );
  const res = await svc.app.request('/api/v1/snapshot', {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'text/plain' },
    body: snapshot,
  });
  if (res.status !== 200) throw new Error(`seed snapshot failed: ${res.status} ${await res.text()}`);
}
await publishSnapshot('owner@example.test', { 'alice@example.test': { level: 'trusted' }, 'dave@example.test': { level: 'trusted' } }, 0);

// ---- HTTPS front door: WoTcher paths → svc, everything else → demo app -----
const server = createServer({ key: readFileSync(keyPath), cert: readFileSync(certPath) }, (req, res) => {
  const chunks: Buffer[] = [];
  req.on('data', (c: Buffer) => chunks.push(c));
  req.on('end', async () => {
    try {
      const url = `${ORIGIN}${req.url ?? '/'}`;
      const path = new URL(url).pathname;
      const method = req.method ?? 'GET';
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) for (const vv of v) headers.append(k, vv);
        else if (v !== undefined) headers.set(k, v);
      }
      const init: RequestInit = { method, headers };
      if (method !== 'GET' && method !== 'HEAD') init.body = Buffer.concat(chunks);
      const wotcherOwned = path === '/.well-known/wotcher' || path.startsWith('/api/v1/');
      const app = wotcherOwned ? svc.app : demo;
      const out = await app.fetch(new Request(url, init));
      res.statusCode = out.status;
      out.headers.forEach((v, k) => {
        if (k !== 'set-cookie') res.setHeader(k, v);
      });
      const cookies = out.headers.getSetCookie();
      if (cookies.length) res.setHeader('set-cookie', cookies);
      const body = Buffer.from(await out.arrayBuffer());
      if (out.status === 204 || body.length === 0) res.end();
      else res.end(body);
    } catch (e) {
      res.statusCode = 500;
      res.end(`fixture error: ${String(e)}`);
    }
  });
});

server.listen(Number(port), '127.0.0.1', () => {
  writeFileSync(
    OUT,
    JSON.stringify(
      { origin: ORIGIN, service_token: serviceTokenHex, owner_key_id: owner.keyId, state_dir: STATE },
      null,
      2
    )
  );
  console.log(`READY ${ORIGIN}`);
});

for (const sig of ['SIGTERM', 'SIGINT'] as const) {
  process.on(sig, () => {
    server.close();
    svc.close();
    process.exit(0);
  });
}
