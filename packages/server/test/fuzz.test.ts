import { describe, expect, it } from 'vitest';
import { VerifyError } from '@wotcher/protocol';
import { H, harness } from './helpers.js';

/**
 * 08/6 — fuzz the snapshot/message wire path. Deterministic PRNG so runs
 * are reproducible. Required property: mutations produce structured
 * rejects, never 5xx and never a crash. (The protocol package's vectors
 * + property tests are the first line; this is the same bytes walking the
 * full HTTP path, CAS included.)
 */

function mulberry32(seed: number) {
  let a = seed;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ACCEPTED = new Set([200, 400, 401, 403, 409, 413, 429]);

describe('wire fuzz (08/6)', () => {
  it('400 mutations of a valid snapshot: never 5xx, always a structured reject unless still valid', async () => {
    const t = await harness();
    const token = await t.login(H.alice, t.keys.alice);
    const base = t.snapshotRaw(t.keys.alice, { [H.bob]: { level: 'trusted', since: 1 }, [H.carol]: { level: 'untrusted' } }, 0);
    const rnd = mulberry32(0xc0ffee);
    const mutate = (): string => {
      const s = base.slice();
      const i = Math.floor(rnd() * s.length);
      const op = Math.floor(rnd() * 7);
      switch (op) {
        case 0:
          return s.slice(0, i) + String.fromCharCode(32 + Math.floor(rnd() * 95)) + s.slice(i + 1); // replace char
        case 1:
          return s.slice(0, i) + s.slice(i + 1); // delete char
        case 2:
          return s.slice(0, i) + '"duplicate":1,' + s.slice(i); // inject field fragment
        case 3:
          return s.slice(0, i); // truncate
        case 4:
          return s + s.slice(i, i + 40); // splice repeat
        case 5:
          return s.replace('"base_slot":0', '"base_slot":0,"base_slot":1'); // duplicate key
        default:
          return 'x'.repeat(Math.floor(rnd() * 400_000)) + s.slice(0, 50); // oversized prefix
      }
    };
    let accepts = 0;
    let rejects = 0;
    for (let n = 0; n < 400; n++) {
      const body = mutate();
      const res = await t.req('PUT', '/api/v1/snapshot', { token, body });
      expect(ACCEPTED.has(res.status), `status ${res.status} on mutation #${n}`).toBe(true);
      if (res.status === 200) accepts++;
      else {
        rejects++;
        expect((res.json as { error?: { version?: string } })?.error?.version).toBe('wotcher/v1');
        expect(typeof (res.json as { error: { code: string } }).error.code).toBe('string');
      }
      // first successful accept advances the slot so CAS also varies the path
      if (accepts > 3) break;
    }
    expect(rejects).toBeGreaterThan(300); // mutations overwhelmingly break seals/parsing
    t.svc.close();
  });

  it('structured rejects also for: empty body, non-JSON, null, array, huge entry map via direct verify', async () => {
    const t = await harness();
    const token = await t.login(H.alice, t.keys.alice);
    for (const body of ['', 'null', '[1,2,3]', 'not json at all', '{}', '{"v":1}']) {
      const r = await t.req('PUT', '/api/v1/snapshot', { token, body });
      expect(r.status).toBe(400);
    }
    // deep nesting bomb: parse must hit the depth cap, not stack-overflow
    const deep = '['.repeat(10_000) + ']'.repeat(10_000);
    const r = await t.req('PUT', '/api/v1/snapshot', { token, body: deep });
    expect(r.status).toBe(400);
    t.svc.close();
  });

  it('verifyArtifact itself only ever throws VerifyError on garbage (no parser leaks)', async () => {
    const { verifyArtifact } = await import('@wotcher/protocol');
    const t = await harness();
    const base = t.snapshotRaw(t.keys.alice, {}, 0);
    const rnd = mulberry32(42);
    for (let n = 0; n < 300; n++) {
      const i = Math.floor(rnd() * base.length);
      const mutated =
        rnd() < 0.5 ? base.slice(0, i) + base.slice(i + 1) : base.slice(0, i) + '\\u00zz' + base.slice(i);
      try {
        verifyArtifact(mutated, { now: Math.floor(Date.now() / 1000) });
      } catch (e) {
        expect(e, `mutation #${n} leaked ${e}`).toBeInstanceOf(VerifyError);
      }
    }
    t.svc.close();
  });
});
