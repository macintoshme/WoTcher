import { describe, expect, it } from 'vitest';
import { casAdvance, SlotLedger } from '../src/cas.js';
import { evaluateGraph, deriveAndEvaluate, type CurrentSnapshot, type EvalConfig } from '../src/evaluate.js';
import type { Snapshot } from '../src/schema.js';

describe('slot CAS (05: Sync = compare-and-swap)', () => {
  it('accepts base == current and occupies base+1', () => {
    expect(casAdvance(0, 0)).toEqual({ ok: true, slot: 1 });
    expect(casAdvance(4, 4)).toEqual({ ok: true, slot: 5 });
  });
  it('stale below current, future above current', () => {
    expect(casAdvance(3, 1)).toEqual({ ok: false, reason: 'stale', current: 3 });
    expect(casAdvance(3, 9)).toEqual({ ok: false, reason: 'future', current: 3 });
  });
  it('ledger is per-handle', () => {
    const l = new SlotLedger();
    expect(l.apply('a@example.com', 0)).toEqual({ ok: true, slot: 1 });
    expect(l.apply('b@example.com', 0)).toEqual({ ok: true, slot: 1 });
    expect(l.apply('a@example.com', 0).reason).toBe('stale');
    expect(l.apply('a@example.com', 1)).toEqual({ ok: true, slot: 2 });
  });
  it('rejects non-integer/negative slots', () => {
    expect(() => casAdvance(-1, 0)).toThrow();
    expect(() => casAdvance(0, 1.5)).toThrow();
  });
});

const EMPTY_SNAP = (over: Partial<Snapshot> = {}): Snapshot =>
  ({
    v: 1,
    type: 'snapshot',
    site: 'https://wot.example.net',
    base_slot: 0,
    published_at: 1_735_372_800,
    entries: {},
    sig: 'x'.repeat(30),
    ...over,
  }) as Snapshot;

const snap = (handle: string, signerKeyId: string, entries: Snapshot['entries'] = {}): CurrentSnapshot => ({
  handle,
  signerKeyId,
  snapshot: EMPTY_SNAP({ entries }),
});

const OWNER = 'wot1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqwlpqxy'; // shape only; evaluate never checks kids
const CFG: EvalConfig = { ownerKeyId: OWNER, moderatorKeyIds: [] };

describe('evaluateGraph invariants (04)', () => {
  it('rejects duplicate snapshots for one handle (service must supply current only)', () => {
    const a = snap('a@example.com', 'wot1a');
    expect(() => evaluateGraph({ snapshots: [a, snap('a@example.com', 'wot1a')] }, CFG)).toThrow(/duplicate/);
  });

  it('rejects one key bound to two handles (pointer rule)', () => {
    expect(() =>
      evaluateGraph({ snapshots: [snap('a@example.com', 'wot1same'), snap('b@example.com', 'wot1same')] }, CFG)
    ).toThrow(/two handles/);
  });

  it('is deterministic: input order never changes the result', () => {
    const snapshots = [
      snap('alice@example.com', 'wot1alice', { 'bob@example.com': { level: 'trusted' } }),
      snap('bob@example.com', 'wot1bob', { 'carol@example.com': { level: 'poor-judgement' } }),
      snap('carol@example.com', 'wot1carol'),
      snap('owner@example.net', OWNER, { 'alice@example.com': { level: 'trusted' } }),
    ];
    const r1 = evaluateGraph({ snapshots }, CFG);
    const r2 = evaluateGraph({ snapshots: [...snapshots].reverse() }, { ...CFG });
    expect(JSON.stringify(r2)).toBe(JSON.stringify(r1));
    expect(Object.keys(r1.subjects)).toEqual([...Object.keys(r1.subjects)].sort());
  });

  it('entries from PoorJudgement/Untrusted issuers never count, even at max', () => {
    // nobody is rooted as Trusted except Owner: a PJ-only graph grants nothing
    const snapshots = [
      snap('owner@example.net', OWNER, { 'pj@example.com': { level: 'poor-judgement' } }),
      snap('pj@example.com', 'wot1pj', { 'friend@example.com': { level: 'trusted' } }),
    ];
    const r = evaluateGraph({ snapshots }, CFG);
    expect(r.subjects['pj@example.com'].class).toBe('poor-judgement');
    expect(r.subjects['friend@example.com'].class).toBeNull();
    expect(r.subjects['friend@example.com'].access).toBe(false);
  });
});

describe('mailbox rule (03): never evaluate stored bytes', () => {
  it('deriveAndEvaluate rejects before the graph sees a broken seal', () => {
    expect(() =>
      deriveAndEvaluate([{ handle: 'a@example.com', raw: '{"v":1' }], CFG, { now: 1_735_372_800 })
    ).toThrow(/parse/);
  });
});
