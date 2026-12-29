import { describe, expect, it } from 'vitest';
import { evaluateGraph, type CurrentSnapshot, type Snapshot } from '../src/evaluate.js';

/**
 * 08/2 — Sybil simulation (disconnected): N=1000 honest identities + 100
 * colluding fresh identities. The ring colludes perfectly (everyone vouches
 * for the next, and they vouch for a victim) but stays DISCONNECTED from
 * any root — so every member must earn ZERO class and ZERO vouch-weight
 * (their words admit nobody). The connected variant (one Trusted insider
 * seeding the ring) is 08/7, covered in the server's burst-e2e.
 *
 * evaluateGraph is pure (no signatures — verification happens upstream),
 * so the simulation runs at graph speed with fabricated voices.
 */

const SITE = 'https://wot.example.net';
const OWNER = 'owner@example.net';
const OWNER_KEY = `key-${OWNER}`; // must match voice()'s key derivation for the Owner handle
const HONEST = 1000;
const RING = 100;
const VICTIM = 'victim@example.net';

const h = (i: number) => `h${String(i).padStart(4, '0')}@example.net`;
const c = (i: number) => `c${String(i).padStart(3, '0')}@example.net`;

function voice(handle: string, entries: Snapshot['entries']): CurrentSnapshot {
  return {
    handle,
    signerKeyId: `key-${handle}`,
    snapshot: {
      v: 1,
      type: 'snapshot',
      site: SITE,
      base_slot: 1,
      published_at: 1_735_372_800,
      entries,
    },
  };
}

const childrenOf = (i: number): number[] => [4 * i + 1, 4 * i + 2, 4 * i + 3, 4 * i + 4].filter((j) => j < HONEST);

const snapshots: CurrentSnapshot[] = [
  // roots seed the honest tree; the Owner's own book vouches for the first four
  voice(OWNER, Object.fromEntries([0, 1, 2, 3].map((j) => [h(j), { level: 'trusted' as const }]))),
  ...Array.from({ length: HONEST }, (_, i) =>
    voice(h(i), Object.fromEntries(childrenOf(i).map((j) => [h(j), { level: 'trusted' as const }])))
  ),
  // the ring: everyone vouches for the next (cycle) AND for the victim —
  // perfect collusion, but no edge reaches any root
  ...Array.from({ length: RING }, (_, i) =>
    voice(c(i), { [c((i + 1) % RING)]: { level: 'trusted' }, [VICTIM]: { level: 'trusted' } })
  ),
];

describe('Sybil simulation, disconnected variant (08/2)', () => {
  const ev = evaluateGraph({ snapshots }, { ownerKeyId: OWNER_KEY });
  const subjects = ev.subjects;

  it('every honest identity in the rooted tree earns class', () => {
    for (let i = 0; i < HONEST; i++) {
      expect(subjects[h(i)]?.class, `${h(i)} honest`).toBe('trusted');
    }
  });

  it('every colluder earns ZERO class and zero vouch-capability', () => {
    for (let i = 0; i < RING; i++) {
      expect(subjects[c(i)]?.class, `${c(i)} colluder`).toBeNull();
      expect(subjects[c(i)]?.access).toBe(false);
      expect(subjects[c(i)]?.vouchCapable).toBe(false);
    }
  });

  it('100 mutual vouches admit nobody: the victim of the ring gets zero class', () => {
    expect(subjects[VICTIM]?.class).toBeNull();
    expect(subjects[VICTIM]?.access).toBe(false);
  });

  it('the ring cannot even dent an honest identity it vouches for', () => {
    // an extra colluder bribes the deepest honest node: no class change,
    // and the briber stays a nobody — vouch-weight of a rootless ring is 0
    const briber = voice(c(100), { [h(HONEST - 1)]: { level: 'trusted' } });
    const ev2 = evaluateGraph({ snapshots: [...snapshots, briber] }, { ownerKeyId: OWNER_KEY });
    expect(ev2.subjects[h(HONEST - 1)]!.class).toBe('trusted'); // unchanged by the extra vouch
    expect(ev2.subjects[c(100)]!.class).toBeNull(); // and the briber is still nobody
  });

  it('reports the simulation metrics (08/2: metrics reported)', () => {
    const withClass = Object.values(subjects).filter((s) => s.class !== null).length;
    console.info(
      `[08/2] sybil: ${HONEST} honest + ${RING} colluding fresh identities; ` +
        `voiced=${snapshots.length}, classified=${withClass} (all honest + Owner), ` +
        `ring classified=${Array.from({ length: RING }, (_, i) => subjects[c(i)]).filter((s) => s && s.class !== null).length}, ` +
        `victims classified=0`
    );
    expect(withClass).toBe(HONEST + 1); // honest tree + Owner; zero ring members
  });
});
