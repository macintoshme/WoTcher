import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { signArtifact, type KeyPair } from '@wotcher/protocol';
import { beforeEach, describe, expect, it } from 'vitest';
import { H, SITE, harness, testKey, type Harness } from './helpers.js';

/**
 * 08/7 — burst detection at the WIRE level (D018, T1 connected variant):
 * one Trusted sponsor mints sole-sponsored handles in a window → the
 * heuristic fires, flags land in the admin panel, auto-pause engages and
 * is VISIBLE to the client via vouch_spread; a second sponsor edge drops
 * the handle and its sole-tree from the count; untrusting the sponsor
 * severs every surviving alt in ONE evaluation; the whole thing sleeps
 * below the dormancy floor.
 *
 * Config here: threshold 3, window 168h, cooldown = seasoning delay (24h),
 * seasoning 24h with invite-exempt ON — the cast logs in exempt so ONLY
 * the burst mechanics move the spread gates in these assertions.
 */

const HOUR = 3600;
const BURST_CFG = (text: string): string =>
  text
    .replace('threshold: 10', 'threshold: 3')
    .replace('delay: 168h', 'delay: 24h')
    .replace('token_ttl: 15m', 'token_ttl: 720h'); // the fake clock jumps by hours

function serviceToken(h: Harness): string {
  return readFileSync(join(h.dir, 'service_token.key'), 'utf8').trim();
}

function act(h: Harness, key: KeyPair, op: 'pause' | 'clear' | 'seasoning', sub: string, until?: number): string {
  return signArtifact(
    {
      v: 1,
      type: 'message',
      kind: 'governance',
      site: SITE,
      published_at: tNow(h),
      op,
      sub,
      ...(until === undefined ? {} : { until }),
    },
    key
  );
}

/* the harness boots with a caller-owned clock; we close over one per test */
let t = 0;
function tNow(_h?: Harness): number {
  return t;
}

async function verdict(h: Harness, handle: string): Promise<boolean> {
  const r = await h.req('POST', '/api/v1/verdict', { body: { handle, origin: SITE }, token: serviceToken(h) });
  expect(r.status).toBe(200);
  return r.json.allow as boolean;
}

describe('burst detection, wire level (08/7)', () => {
  let h: Harness;
  beforeEach(async () => {
    t = Math.floor(Date.now() / 1000) - 24 * HOUR; // behind wall time: journal ingest can never undercut the fake anchors
  });

  it('fires on a sole-tree burst: flags, client-visible auto-pause, held growth, second-edge cut, one-evaluation severance', async () => {
    h = await harness({ now: () => t, config: BURST_CFG });
    // rooted cast: owner + mod1 + four Trusted (dormancy floor = 2 × 3 = 6)
    const tokens: Record<string, string> = {};
    for (const [name, key] of [
      ['owner', h.keys.owner],
      ['mod1', h.keys.mod1],
    ] as const) {
      tokens[name] = await h.login(H[name], key);
    }
    let snap = h.snapshotRaw(h.keys.owner, { [H.alice]: { level: 'trusted' }, [H.bob]: { level: 'trusted' }, [H.carol]: { level: 'trusted' } }, 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.owner })).status).toBe(200);
    for (const [name, key] of [['alice', h.keys.alice], ['bob', h.keys.bob], ['carol', h.keys.carol]] as const) {
      tokens[name] = await h.login(H[name], key);
    }

    // the farm: alice mints sole-sponsored alts, each a distinct time
    const alts: { handle: string; key: KeyPair }[] = ['alt1', 'alt2', 'alt3'].map((n) => ({
      handle: `${n}@example.net`,
      key: testKey(n),
    }));
    for (const a of alts) {
      t += 30 * 60;
      await h.login(a.handle, a.key);
    }
    snap = h.snapshotRaw(
      h.keys.alice,
      Object.fromEntries(alts.map((a) => [a.handle, { level: 'trusted' as const }])),
      0
    );
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.alice })).status).toBe(200);

    // tree growth: alt2 (itself sole-sponsored) vouches onward — alt2b is
    // in alice's sole-tree DOWN the chain and must count toward her burst
    t += 30 * 60;
    const alt2b = { handle: 'alt2b@example.net', key: testKey('alt2b') };
    await h.login(alt2b.handle, alt2b.key);
    const tokAlt2 = await h.login(alts[1].handle, alts[1].key);
    snap = h.snapshotRaw(alts[1].key, { [alt2b.handle]: { level: 'trusted' } }, 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokAlt2 })).status).toBe(200);

    // --- the heuristic fired: flags view (07-B) shows the shape ---
    const flags = await h.req('GET', '/api/v1/governance/flags', { token: serviceToken(h) });
    expect(flags.status).toBe(200);
    expect(flags.json.dormant).toBe(false);
    // the Owner is the root of the sole-tree too — flagged (honest) but
    // exempt from firing (the launch party, D018)
    const ownerFlag = flags.json.sponsors.find((x: { sponsor: string }) => x.sponsor === H.owner);
    expect(ownerFlag.fired).toBe(false);
    const s = flags.json.sponsors.find((x: { sponsor: string }) => x.sponsor === H.alice);
    expect(s.count).toBe(4); // alt1..alt3 + alt2b through the chain
    expect(s.leaves).toContain(alt2b.handle);
    expect(s.fired).toBe(true);
    expect(s.until).toBe(s.anchor + 24 * HOUR); // cooldown = "match" the seasoning delay

    // --- client-visible: the sponsor's own responses say paused, not silent ---
    const mine = await h.req('GET', '/api/v1/snapshot', { token: tokens.alice });
    expect(mine.json.vouch_spread).toEqual({ state: 'paused', until: s.until, reason: 'moderation-review' });

    // --- the constitution: existing alts SURVIVE the pause (it is not
    // severance); but growth after the anchor is HELD (pair gate) ---
    expect(await verdict(h, alts[0].handle)).toBe(true);
    t += HOUR;
    const alt4 = { handle: 'alt4@example.net', key: testKey('alt4') }; // created AFTER the anchor
    await h.login(alt4.handle, alt4.key);
    snap = h.snapshotRaw(
      h.keys.alice,
      Object.fromEntries([...alts, alt4].map((a) => [a.handle, { level: 'trusted' as const }])),
      1
    );
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.alice })).status).toBe(200);
    expect(await verdict(h, alt4.handle)).toBe(false); // held by the directed pause gate
    expect(await verdict(h, alt2b.handle)).toBe(true); // alt2 still spreads (alt2 itself survives)

    // --- ancestry view (D019) traces it before anyone acts ---
    const anc = await h.req('GET', `/api/v1/governance/ancestry?sub=${encodeURIComponent(H.alice)}`, {
      token: serviceToken(h),
    });
    expect(anc.status).toBe(200);
    expect(anc.json.sole_tree.sort()).toEqual([alts[0].handle, alts[1].handle, alts[2].handle, alt2b.handle, alt4.handle].sort());

    // --- a SECOND sponsor edge drops the handle AND its sole-tree ---
    snap = h.snapshotRaw(h.keys.bob, { [alts[1].handle]: { level: 'trusted' } }, 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.bob })).status).toBe(200);
    const flags2 = await h.req('GET', '/api/v1/governance/flags', { token: serviceToken(h) });
    const s2 = flags2.json.sponsors.find((x: { sponsor: string }) => x.sponsor === H.alice);
    expect(s2.count).toBe(3); // alt2 AND its subtree alt2b dropped; alt4 joined the count
    expect(s2.leaves).not.toContain(alts[1].handle);
    expect(s2.leaves).not.toContain(alt2b.handle);
    const ancAlt2 = await h.req('GET', `/api/v1/governance/ancestry?sub=${encodeURIComponent(alts[1].handle)}`, {
      token: serviceToken(h),
    });
    expect(ancAlt2.json.sole).toBe(false);
    expect(ancAlt2.json.ever_corroborated).toBe(true);
    expect(ancAlt2.json.sponsors.sort()).toEqual([H.alice, H.bob].sort());
    // Still over threshold → the pause stands. Note what "stands" MEANS
    // when the burst shape changes: the pause anchors on the CURRENT set's
    // crossing moment, so alt4 — now the 3rd of 3 — is itself a surviving
    // burst leaf, no longer growth-after-crossing. Gates are derived and
    // live; pausing never punishes what already exists (constitution).
    expect(s2.fired).toBe(true);
    expect(await verdict(h, alt4.handle)).toBe(true);

    // --- untrusting the sponsor severs every surviving alt in ONE eval ---
    snap = h.snapshotRaw(h.keys.alice, {}, 2); // alice removes all her alt entries
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.alice })).status).toBe(200);
    expect(await verdict(h, alts[0].handle)).toBe(false); // severed: sole root gone
    expect(await verdict(h, alts[2].handle)).toBe(false); // severed
    expect(await verdict(h, alt4.handle)).toBe(false); // severed — cannot regrow
    expect(await verdict(h, alts[1].handle)).toBe(true); // corroborated via bob — survives by design
    expect(await verdict(h, alt2b.handle)).toBe(true); // still under alt2

    // The burst no longer exists (count 0) so the pause lifted itself.
    // Re-publishing alt4's words brings its class right back — proof the
    // earlier denies were propagation holds and governance states, never
    // forged punishment: only the WORDS move trust.
    snap = h.snapshotRaw(h.keys.alice, { [alt4.handle]: { level: 'trusted' } }, 3);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.alice })).status).toBe(200);
    expect(await verdict(h, alt4.handle)).toBe(true);
    expect(await verdict(h, alts[0].handle)).toBe(false); // words still removed: still out
  });

  it('is dormant below 2 × threshold rooted accounts — the same shape sleeps', async () => {
    // Owner + sponsor + 3 fresh alts = 5 rooted < 2 × 3. The Moderator key
    // counts as rooted from config alone, so this site runs with none.
    h = await harness({
      now: () => t,
      config: (text) => BURST_CFG(text).replace(`moderators: [${testKey('mod1').keyId}]`, 'moderators: []'),
    });
    const tokens: Record<string, string> = {};
    tokens.owner = await h.login(H.owner, h.keys.owner);
    const aKey = testKey('lone-sponsor');
    tokens.a = await h.login('spammer@example.net', aKey);
    let snap = h.snapshotRaw(h.keys.owner, { 'spammer@example.net': { level: 'trusted' } }, 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.owner })).status).toBe(200);
    // a full burst SHAPE (threshold reached) — but on a young site:
    const farm: Record<string, { level: 'trusted' }> = {};
    for (const n of ['x1', 'x2', 'x3']) {
      t += 60;
      farm[`${n}@example.net`] = { level: 'trusted' };
      await h.login(`${n}@example.net`, testKey(n));
    }
    snap = h.snapshotRaw(aKey, farm, 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.a })).status).toBe(200);

    const flags = await h.req('GET', '/api/v1/governance/flags', { token: serviceToken(h) });
    expect(flags.json.dormant).toBe(true);
    expect(flags.json.sponsors).toEqual([]);
    expect(flags.json.rooted_count).toBeLessThan(6);
    const mine = await h.req('GET', '/api/v1/snapshot', { token: tokens.a });
    expect(mine.json.vouch_spread).toEqual({ state: 'active' }); // dormant: nobody is paused
    expect(await verdict(h, 'x1@example.net')).toBe(true); // growth is NOT held while dormant
  });

  it('governance acts over the wire: governor-only, pause holds growth, clear lifts + suppresses, new growth re-arms', async () => {
    h = await harness({ now: () => t, config: BURST_CFG });
    // reuse the fire shape: cast + a farm that is CURRENTLY firing
    const tokens: Record<string, string> = {};
    tokens.owner = await h.login(H.owner, h.keys.owner);
    tokens.mod1 = await h.login(H.mod1, h.keys.mod1);
    let snap = h.snapshotRaw(h.keys.owner, { [H.alice]: { level: 'trusted' }, [H.bob]: { level: 'trusted' }, [H.carol]: { level: 'trusted' } }, 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.owner })).status).toBe(200);
    tokens.alice = await h.login(H.alice, h.keys.alice);
    await h.login(H.bob, h.keys.bob);
    await h.login(H.carol, h.keys.carol);
    const alts = ['m1', 'm2', 'm3', 'm4'].map((n) => ({ handle: `${n}@example.net`, key: testKey(n) }));
    for (const a of alts) {
      t += 30 * 60;
      await h.login(a.handle, a.key);
    }
    snap = h.snapshotRaw(h.keys.alice, Object.fromEntries(alts.map((a) => [a.handle, { level: 'trusted' as const }])), 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.alice })).status).toBe(200);
    const fireCheck = await h.req('GET', '/api/v1/governance/flags', { token: serviceToken(h) });
    expect(fireCheck.json.sponsors.find((x: { sponsor: string }) => x.sponsor === H.alice).fired).toBe(true);

    // the mod acts via API B: a NON-governor's signed act is refused…
    const forged = await h.req('POST', '/api/v1/governance/actions', {
      body: act(h, h.keys.alice, 'clear', H.alice),
      token: serviceToken(h),
    });
    expect(forged.status).toBe(403);
    expect(forged.json.error.code).toBe('not-moderator');
    // …and without the service token, not even a mod gets in
    const noTok = await h.req('POST', '/api/v1/governance/actions', { body: act(h, h.keys.mod1, 'clear', H.alice) });
    expect(noTok.status).toBe(401);

    // mod clear: pause lifted, burst SUPPRESSED but still VISIBLE (never silent)
    const clear = await h.req('POST', '/api/v1/governance/actions', {
      body: act(h, h.keys.mod1, 'clear', H.alice),
      token: serviceToken(h),
    });
    expect(clear.status).toBe(200);
    expect(clear.json.effect.spread).toEqual({ state: 'active' });
    const flags = await h.req('GET', '/api/v1/governance/flags', { token: serviceToken(h) });
    const s = flags.json.sponsors.find((x: { sponsor: string }) => x.sponsor === H.alice);
    expect(s.count).toBe(4); // visible as a flag…
    expect(s.suppressed).toBe(true); // …but not firing
    expect(s.fired).toBe(false);
    const mine = await h.req('GET', '/api/v1/snapshot', { token: tokens.alice });
    expect(mine.json.vouch_spread).toEqual({ state: 'active' });

    // the transcript (D022): the act is in the journal, ordered, attributed
    const feed = await h.req('GET', '/api/v1/governance/feed', { token: serviceToken(h) });
    expect(feed.status).toBe(200);
    const acts = feed.json.acts.filter((a: { sub: string }) => a.sub === H.alice);
    expect(acts).toHaveLength(1);
    expect(acts[0]).toMatchObject({ op: 'clear', actor_key_id: h.keys.mod1.keyId, actor_is_governor: true });
    expect((await h.req('GET', '/api/v1/snapshot?history=1', { token: tokens.alice })).json.history.length).toBeGreaterThan(0);

    // mod-clearing a farmer who keeps farming does NOT buy silence: one new
    // sole-tree leaf after the clear re-arms the firing
    t += 2 * HOUR;
    const alt5 = { handle: 'm5@example.net', key: testKey('m5') };
    await h.login(alt5.handle, alt5.key);
    snap = h.snapshotRaw(
      h.keys.alice,
      Object.fromEntries([...alts, alt5].map((a) => [a.handle, { level: 'trusted' as const }])),
      1
    );
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.alice })).status).toBe(200);
    const flags3 = await h.req('GET', '/api/v1/governance/flags', { token: serviceToken(h) });
    const s3 = flags3.json.sponsors.find((x: { sponsor: string }) => x.sponsor === H.alice);
    expect(s3.suppressed).toBe(false);
    expect(s3.fired).toBe(true);
    const mine3 = await h.req('GET', '/api/v1/snapshot', { token: tokens.alice });
    expect(mine3.json.vouch_spread.state).toBe('paused');

    // a manual pause act on a CLEAN subject also holds growth (07 actions:
    // "clear or extend a vouch-spread pause"), and seasoning overrides work
    const neo = { handle: 'neo@example.net', key: testKey('neo') };
    t += 60;
    const tokNeo = await h.login(neo.handle, neo.key, false); // NOT invite-exempt → seasoned (24h)
    const neoRead = await h.req('GET', '/api/v1/snapshot', { token: tokNeo });
    expect(neoRead.json.vouch_spread.state).toBe('seasoning');
    const exempt = await h.req('POST', '/api/v1/governance/actions', {
      body: act(h, h.keys.mod1, 'seasoning', neo.handle, 0), // explicit knob: exempt NOW
      token: serviceToken(h),
    });
    expect(exempt.status).toBe(200);
    expect(exempt.json.effect.spread).toEqual({ state: 'active' });
    // and a manual pause on a non-firing account holds its NEW growth:
    const pause = await h.req('POST', '/api/v1/governance/actions', {
      body: act(h, h.keys.mod1, 'pause', neo.handle, tNow(h) + 48 * HOUR),
      token: serviceToken(h),
    });
    expect(pause.status).toBe(200);
    expect(pause.json.effect.spread).toEqual({ state: 'paused', until: tNow(h) + 48 * HOUR, reason: 'moderation-review' });
  });
});
