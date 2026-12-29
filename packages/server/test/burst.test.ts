import { describe, expect, it } from 'vitest';
import { burstReport, type BurstConfig, type BurstInput } from '../src/burst.js';

/**
 * Sole-sponsor burst heuristic (04 #2, D018, 08/7) — pure-function level.
 * The full wire-level scenario (auto-pause visible via vouch_spread,
 * severance in one evaluation, dormancy end-to-end) is lifecycle.test.ts.
 */

const HOUR = 3600;
const NOW = 1_735_372_800;
const CFG: BurstConfig = { threshold: 3, window: 168 * HOUR, cooldown: 24 * HOUR, autoPause: true };
const OWNER = 'owner@example.net';

/** n fresh leaves at NOW - n*600 … NOW - 600 (oldest first), sponsored by s */
function mintLeaves(s: string, n: number, ageStep = 600) {
  const targets = new Set<string>();
  const firstSeen = new Map<string, number>();
  for (let k = 1; k <= n; k++) {
    const h = `alt${k}@example.net`;
    targets.add(h);
    firstSeen.set(h, NOW - (n - k + 1) * ageStep); // distinct, ascending
  }
  return { targets, firstSeen };
}

function input(over: Partial<BurstInput> & { edges: Map<string, Set<string>> }): BurstInput {
  const firstSeen = new Map<string, number>([[OWNER, NOW - 400 * 86_400]]);
  for (const t of over.edges.values()) for (const h of t) if (!firstSeen.has(h)) firstSeen.set(h, NOW - 400 * 86_400);
  return {
    everCoSponsored: new Set(),
    firstSeen,
    rootedCount: 100, // non-dormant unless a test lowers it
    owner: OWNER,
    now: NOW,
    cfg: CFG,
    clearedAt: new Map(),
    ...over,
  };
}

describe('burst heuristic (D018/08/7)', () => {
  it('is dormant below 2 × threshold rooted accounts, regardless of shape', () => {
    const { targets, firstSeen } = mintLeaves('s', 12);
    const edges = new Map([['sponsor@example.net', targets]]);
    const r = burstReport(input({ edges, rootedCount: 5 })); // < 2×3
    expect(r.dormant).toBe(true);
    expect(r.sponsors).toEqual([]);
    const r2 = burstReport(input({ edges, firstSeen, rootedCount: 6 })); // exactly floor
    expect(r2.dormant).toBe(false);
    expect(r2.sponsors[0]?.count).toBe(12);
  });

  it('12 sole-sponsored fresh leaves fire: anchor = when threshold was crossed, cooldown from there', () => {
    const { targets, firstSeen } = mintLeaves('s', 12);
    const edges = new Map([['sponsor@example.net', targets]]);
    const r = burstReport(input({ edges, firstSeen }));
    const s = r.sponsors[0]!;
    expect(s.count).toBe(12);
    expect(s.fired).toBe(true);
    // leaves are NOW-12*600 … NOW-600; the 3rd oldest crossed the line
    const thirdOldest = NOW - 10 * 600;
    expect(s.anchor).toBe(thirdOldest);
    expect(s.until).toBe(thirdOldest + CFG.cooldown);
    expect(s.leaves).toEqual([...s.leaves].sort((a, b) => firstSeen.get(a)! - firstSeen.get(b)!));
  });

  it('a live second sponsor edge drops the handle AND its sole subtree from the count', () => {
    const { targets, firstSeen } = mintLeaves('s', 6);
    targets.add('mid@example.net'); // an in-window sole leaf that gets a second sponsor
    firstSeen.set('mid@example.net', NOW - 3600);
    firstSeen.set('under-mid@example.net', NOW - 1800);
    const edges = new Map([
      ['sponsor@example.net', targets],
      ['second@example.net', new Set(['mid@example.net'])],
      ['mid@example.net', new Set(['under-mid@example.net'])], // sole tree hanging off mid
    ]);
    const r = burstReport(input({ edges, firstSeen }));
    const s = r.sponsors.find((x) => x.sponsor === 'sponsor@example.net')!;
    expect(s.count).toBe(6); // mid + under-mid gone, not just mid
    expect(s.leaves).not.toContain('mid@example.net');
    expect(s.leaves).not.toContain('under-mid@example.net');
  });

  it('a second edge that EVER existed excludes permanently, even after the sponsor vanishes', () => {
    const { targets, firstSeen } = mintLeaves('s', 4);
    targets.add('was-co@example.net');
    firstSeen.set('was-co@example.net', NOW - 900);
    const edges = new Map([['sponsor@example.net', targets]]);
    const r = burstReport(input({ edges, firstSeen, everCoSponsored: new Set(['was-co@example.net']) }));
    expect(r.sponsors[0]!.count).toBe(4);
    expect(r.sponsors[0]!.leaves).not.toContain('was-co@example.net');
  });

  it('adds of EXISTING handles never count, but the tree walks through them', () => {
    const { targets, firstSeen } = mintLeaves('s', 2);
    targets.add('veteran@example.net'); // sole link, but ancient: no count
    firstSeen.set('veteran@example.net', NOW - 300 * 86_400);
    targets.add('fresh-under-veteran@example.net'); // new leaf down the sole chain
    firstSeen.set('fresh-under-veteran@example.net', NOW - 1200);
    const edges = new Map([['sponsor@example.net', targets]]);
    const r = burstReport(input({ edges, firstSeen }));
    const s = r.sponsors[0]!;
    expect(s.count).toBe(3); // 2 alts + 1 fresh-under-veteran; the veteran itself: no
    expect(s.leaves).toContain('fresh-under-veteran@example.net');
    expect(s.leaves).not.toContain('veteran@example.net');
  });

  it('a sole chain (tree growth) counts as the sponsor’s burst', () => {
    // s → a1 → a2 → a3, each solely sponsored down the line, all fresh
    const firstSeen = new Map<string, number>([
      ['a1@example.net', NOW - 3000],
      ['a2@example.net', NOW - 2000],
      ['a3@example.net', NOW - 1000],
    ]);
    const edges = new Map<string, Set<string>>([
      ['s@example.net', new Set(['a1@example.net'])],
      ['a1@example.net', new Set(['a2@example.net'])],
      ['a2@example.net', new Set(['a3@example.net'])],
    ]);
    const r = burstReport(input({ edges, firstSeen }));
    expect(r.sponsors.find((x) => x.sponsor === 's@example.net')!.count).toBe(3);
  });

  it('mutual vouching is a second sponsor edge on the path, so no burst counts', () => {
    // x↔y vouch each other: y's entry for x is a second sponsor on x's path,
    // which cuts x (and anything under it) — corroborated identities are not
    // alt-farm signals. The walk must also TERMINATE despite the cycle.
    const firstSeen = new Map<string, number>([
      ['x@example.net', NOW - 3000],
      ['y@example.net', NOW - 2000],
    ]);
    const edges = new Map<string, Set<string>>([
      ['s@example.net', new Set(['x@example.net'])],
      ['x@example.net', new Set(['y@example.net'])],
      ['y@example.net', new Set(['x@example.net'])], // x↔y mutual
    ]);
    const r = burstReport(input({ edges, firstSeen, cfg: { ...CFG, threshold: 2 } }));
    expect(r.sponsors).toEqual([]);
  });

  it('auto_pause=false flags without firing; an expired cooldown never fires; the Owner flags but never fires', () => {
    const { targets, firstSeen } = mintLeaves('s', 4);
    const edges = new Map([['sponsor@example.net', targets]]);
    expect(burstReport(input({ edges, firstSeen, cfg: { ...CFG, autoPause: false } })).sponsors[0]!.fired).toBe(false);

    // leaves still IN WINDOW but the crossing moment + cooldown is past:
    // the burst stays visible as a flag, the pause it once implied is gone
    const aged = mintLeaves('s', 4, 30 * HOUR); // NOW-120h … NOW-30h, all ≤168h
    const edgesOld = new Map([['sponsor@example.net', aged.targets]]);
    const r = burstReport(input({ edges: edgesOld, firstSeen: aged.firstSeen }));
    const s = r.sponsors[0]!;
    expect(s.count).toBe(4);
    expect(s.anchor).toBeLessThan(NOW - CFG.cooldown); // crossing long past
    expect(s.fired).toBe(false);
    expect(s.until).toBeNull();

    // same shape on the Owner's account: flagged, never fired
    const edgesOwn = new Map([[OWNER, targets]]);
    const ro = burstReport(input({ edges: edgesOwn, firstSeen }));
    expect(ro.sponsors[0]!.sponsor).toBe(OWNER);
    expect(ro.sponsors[0]!.fired).toBe(false);
  });

  it('a clear suppresses the firing — until the tree grows again', () => {
    const { targets, firstSeen } = mintLeaves('s', 4); // all older than the clear
    const edges = new Map([['sponsor@example.net', targets]]);
    const clearedAt = new Map([['sponsor@example.net', NOW - 60]]);
    const suppressed = burstReport(input({ edges, firstSeen, clearedAt })).sponsors[0]!;
    expect(suppressed.suppressed).toBe(true);
    expect(suppressed.fired).toBe(false);
    expect(suppressed.count).toBe(4); // still VISIBLE as a flag, not silent

    // one new sole leaf after the clear: re-armed, loud again
    targets.add('alt99@example.net');
    firstSeen.set('alt99@example.net', NOW - 30);
    const rearmed = burstReport(input({ edges, firstSeen, clearedAt })).sponsors[0]!;
    expect(rearmed.suppressed).toBe(false);
    expect(rearmed.fired).toBe(true);
    expect(rearmed.count).toBe(5);
  });

  it('PoorJudgement/Untrusted edges sponsor nothing (soleSponsor counts sponsorship only)', () => {
    // handled upstream: `edges` only carries trusted-level entries. This test
    // pins the contract: two trusted edges = never sole.
    const firstSeen = new Map([['h@example.net', NOW - 600]]);
    const edges = new Map([
      ['s1@example.net', new Set(['h@example.net'])],
      ['s2@example.net', new Set(['h@example.net'])],
    ]);
    const r = burstReport(input({ edges, firstSeen }));
    expect(r.sponsors).toEqual([]);
  });
});
