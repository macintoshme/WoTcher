import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { generateKey, signVerdict, type KeyPair, type VerdictBody } from '@wotcher/protocol';
import { wotGuard, type Identity } from '../src/guard.js';

/**
 * The guard trusts seals, not servers (07): every failure mode of the
 * WoTcher must degrade to a refusal, never a bypass (08: unforgeability
 * over availability).
 */

const SITE = 'https://wot.example.net';
const key = (label: string): KeyPair =>
  generateKey(new Uint8Array(createHash('sha256').update(`WOT TEST ONLY ${label}`).digest()));

const service = key('service');

function makeVerdict(
  over: Partial<VerdictBody> & { sub: string },
  signWith: KeyPair = service,
  now = 1_735_372_800
): string {
  return signVerdict(
    {
      v: 1,
      typ: 'verdict',
      iss: signWith.keyId,
      aud: SITE,
      allow: true,
      level: 'trusted',
      policy_epoch: 0,
      iat: now,
      exp: now + 60,
      ...over,
    },
    signWith
  );
}

interface Stub {
  fetch: typeof fetch;
  calls: string[];
}

/** Stub WoTcher: discovery doc + canned verdicts per handle. */
function woTcherStub(verdicts: Record<string, string | 'boom'>): Stub {
  const calls: string[] = [];
  const fetchImpl = ((input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const path = url.slice(SITE.length);
    calls.push(path);
    if (path === '/.well-known/wotcher') {
      return Promise.resolve(Response.json({ service_key_id: service.keyId }));
    }
    if (path === '/api/v1/verdict') {
      const body = JSON.parse(String((init?.body as string) ?? '{}')) as { handle?: string };
      const v = verdicts[body.handle ?? ''];
      if (v === 'boom') return Promise.resolve(new Response('gone', { status: 500 }));
      if (v === undefined) return Promise.resolve(Response.json({})); // no verdict field
      return Promise.resolve(Response.json({ verdict: v, policy_epoch: 0 }));
    }
    return Promise.resolve(new Response('nope', { status: 404 }));
  }) as typeof fetch;
  return { fetch: fetchImpl, calls };
}

const identityFrom = (header: string | null): Identity | null => {
  if (!header) return null;
  const [email, verified, invite] = header.split('|');
  return { handle: email, emailVerified: verified !== 'false', ...(invite ? { inviteCode: invite } : {}) };
};

function build(stub: Stub, clock: { t: number }) {
  return wotGuard({
    woTcher: SITE,
    origin: SITE,
    serviceToken: 'ab'.repeat(32),
    grantSecret: 'cd'.repeat(32),
    identity: (req) => identityFrom(req.headers.get('x-test-identity')),
    fetchImpl: stub.fetch,
    now: () => clock.t,
  });
}

const reqFor = (identity: string | null) =>
  new Request(`${SITE}/private`, { headers: identity ? { 'x-test-identity': identity } : {} });

describe('wotGuard decide (02/07)', () => {
  it('no principal → 401 before the WoT is consulted (no fetch)', async () => {
    const stub = woTcherStub({});
    const d = await build(stub, { t: 1_735_372_830 }).decide(reqFor(null));
    expect(d.kind).toBe('no-identity');
    expect(stub.calls).toEqual([]);
  });

  it('unverified email is refused outright (08 T9)', async () => {
    const stub = woTcherStub({});
    const g = build(stub, { t: 1_735_372_830 });
    const d = await g.decide(reqFor('someone@example.com|false'));
    expect(d.kind).toBe('unverified');
    expect(stub.calls).toEqual([]); // never even asked
    const res = g.responseFor(d);
    expect(res.status).toBe(403);
  });

  it('allow verdict → allow; deny verdict → deny with the explanatory page', async () => {
    const stub = woTcherStub({
      'alice@example.com': makeVerdict({ sub: 'alice@example.com' }),
      'bob@example.com': makeVerdict({ sub: 'bob@example.com', allow: false, level: null }),
    });
    const g = build(stub, { t: 1_735_372_830 });
    const ok = await g.decide(reqFor('alice@example.com|true'));
    expect(ok.kind).toBe('allow');
    const denied = await g.decide(reqFor('bob@example.com|true'));
    expect(denied.kind).toBe('deny');
    const page = await g.responseFor(denied).text();
    // mandated copy: publishing is pull-based — the vouch lands when its
    // author's plugin next syncs
    expect(page).toMatch(/next syncs/);
    expect(page).toContain('bob@example.com'); // it addresses the visitor's own status, nothing else
  });

  it('caches per handle until exp; never serves past it', async () => {
    const t = { t: 1_735_372_830 };
    const stub = woTcherStub({ 'alice@example.com': makeVerdict({ sub: 'alice@example.com' }, service, 1_735_372_800) });
    const g = build(stub, t);
    await g.decide(reqFor('alice@example.com|true'));
    await g.decide(reqFor('alice@example.com|true'));
    const verdictFetches = stub.calls.filter((p) => p === '/api/v1/verdict').length;
    expect(verdictFetches).toBe(1); // discovery + one verdict
    t.t += 61; // past exp
    await g.decide(reqFor('alice@example.com|true'));
    expect(stub.calls.filter((p) => p === '/api/v1/verdict').length).toBe(2);
  });

  it('a policy-epoch change clears the whole cache immediately (T10)', async () => {
    const t = { t: 1_735_372_830 };
    const stub: Stub = {
      calls: [],
      fetch: ((input: string | URL | Request, init?: RequestInit) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        const path = url.slice(SITE.length);
        stub.calls.push(path);
        if (path === '/.well-known/wotcher')
          return Promise.resolve(Response.json({ service_key_id: service.keyId }));
        void 0;
        const handle = (JSON.parse(String(init?.body ?? '{}')).handle ?? '') as string;
        // epoch escalates on every verdict call
        const epoch = stub.calls.filter((p) => p === '/api/v1/verdict').length;
        return Promise.resolve(
          Response.json({
            verdict: makeVerdict({ sub: handle, policy_epoch: epoch }, service, t.t),
            policy_epoch: epoch,
          })
        );
      }) as typeof fetch,
    };
    const g = build(stub, t);
    await g.decide(reqFor('alice@example.com|true')); // epoch 1
    await g.decide(reqFor('bob@example.com|true')); // epoch 2 → clears alice's fresh entry
    await g.decide(reqFor('alice@example.com|true')); // must re-fetch, not hit cache
    expect(stub.calls.filter((p) => p === '/api/v1/verdict').length).toBe(3);
  });

  it('WoTcher down / erroring → 503 fail-closed, with retry-after', async () => {
    const stub = woTcherStub({ 'alice@example.com': 'boom' });
    const g = build(stub, { t: 1_735_372_830 });
    const d = await g.decide(reqFor('alice@example.com|true'));
    expect(d.kind).toBe('unavailable');
    const res = g.responseFor(d);
    expect(res.status).toBe(503);
    expect(res.headers.get('retry-after')).toBe('10');
  });

  it('fetch itself exploding (DNS dead) is also fail-closed', async () => {
    const g = wotGuard({
      woTcher: SITE,
      origin: SITE,
      serviceToken: 'ab'.repeat(32),
      grantSecret: 'cd'.repeat(32),
      identity: (req) => identityFrom(req.headers.get('x-test-identity')),
      fetchImpl: (() => Promise.reject(new Error('ECONNREFUSED'))) as typeof fetch,
      now: () => 1_735_372_830,
    });
    const d = await g.decide(reqFor('alice@example.com|true'));
    expect(d.kind).toBe('unavailable');
  });

  it('a verdict signed by the wrong key is NEVER accepted, even after key refresh', async () => {
    const rogue = key('rogue-service');
    const stub = woTcherStub({ 'alice@example.com': makeVerdict({ sub: 'alice@example.com' }, rogue) });
    const g = build(stub, { t: 1_735_372_830 });
    const d = await g.decide(reqFor('alice@example.com|true'));
    expect(d.kind).toBe('unavailable'); // discovery says service key; seal is rogue → refuse
    expect(stub.calls.filter((p) => p === '/.well-known/wotcher').length).toBe(2); // tried refresh once
  });

  it('a verdict issued for another site is useless here', async () => {
    const text = makeVerdict({ sub: 'alice@example.com', aud: 'https://other.example.net' as never });
    const stub = woTcherStub({ 'alice@example.com': text });
    const g = build(stub, { t: 1_735_372_830 });
    const d = await g.decide(reqFor('alice@example.com|true'));
    expect(d.kind).toBe('unavailable');
  });

  it('a junk response body is fail-closed, not a bypass', async () => {
    const stub: Stub = {
      calls: [],
      fetch: ((input: string | URL | Request) => {
        const path = (typeof input === 'string' ? input : input.toString()).slice(SITE.length);
        stub.calls.push(path);
        if (path === '/.well-known/wotcher') return Promise.resolve(Response.json({ service_key_id: service.keyId }));
        return Promise.resolve(Response.json({ surprise: true }));
      }) as typeof fetch,
    };
    const g = build(stub, { t: 1_735_372_830 });
    const d = await g.decide(reqFor('alice@example.com|true'));
    expect(d.kind).toBe('unavailable');
  });
});

describe('wotGuard extension handoff (02 step 4)', () => {
  it('allowed identity → opaque grant string; denied → the same decision', async () => {
    const stub = woTcherStub({
      'alice@example.com': makeVerdict({ sub: 'alice@example.com' }),
      'bob@example.com': makeVerdict({ sub: 'bob@example.com', allow: false, level: null }),
    });
    const g = build(stub, { t: 1_735_372_830 });
    const out = await g.grantFor(reqFor('alice@example.com|true|' + 'a'.repeat(32)));
    expect(out).toMatchObject({ expires_in: 60 });
    if ('grant' in out) {
      expect(out.grant.split('.')).toHaveLength(2); // payload.signature, opaque
    } else {
      throw new Error('expected a grant');
    }
    const denied = await g.grantFor(reqFor('bob@example.com|true'));
    expect('grant' in denied).toBe(false);
  });
});
