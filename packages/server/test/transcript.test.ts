import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { signArtifact } from '@wotcher/protocol';
import { openDb } from '../src/db.js';
import { deriveState } from '../src/state.js';
import { journalRows } from '../src/journal.js';
import { H, SITE, harness, testKey } from './helpers.js';

/**
 * PHASE-4 GATE: the governance transcript is fully reconstructable from
 * the journal. We live-act a rich governance history (mod votes, Owner
 * override, key rotation, pause/clear acts), then replay the journal into
 * a FRESH database and require the governance views to agree to the byte.
 *
 * Deliberately compared: everything the journal carries — acts, standing
 * votes, overrides, key changes, verdicts. NOT compared: account-age gates
 * (seasoning), whose login-time anchors live in the handles cache, which a
 * journal-only replay cannot know (snapshot ingest is the journal's best
 * anchor; see state.ts firstSeen).
 */

const T0 = 1_770_000_000;

describe('governance transcript reconstruction (Phase 4 gate)', () => {
  it('replays a live governance history from journal rows into identical state', async () => {
    let t = T0;
    const h = await harness({ now: () => t });
    const tokens: Record<string, string> = {};
    tokens.owner = await h.login(H.owner, h.keys.owner);
    tokens.mod1 = await h.login(H.mod1, h.keys.mod1);
    tokens.alice = await h.login(H.alice, h.keys.alice);
    tokens.dave = await h.login(H.dave, h.keys.dave);
    tokens.carol = await h.login(H.carol, h.keys.carol);

    // Owner roots alice + carol; dave is graph-trusted via ALICE (the
    // Owner's own entry for a subject IS the override vote — while the
    // Owner vouches, no mod tally can exclude; so keep the Owner neutral here)
    let snap = h.snapshotRaw(h.keys.owner, {
      [H.alice]: { level: 'trusted' },
      [H.carol]: { level: 'trusted' },
    }, 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.owner })).status).toBe(200);
    snap = h.snapshotRaw(h.keys.alice, { [H.dave]: { level: 'trusted' } }, 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.alice })).status).toBe(200);

    // 1. mod vote excludes dave (1-0, fail-closed)
    snap = h.snapshotRaw(h.keys.mod1, { [H.dave]: { level: 'untrusted' } }, 0);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.mod1 })).status).toBe(200);
    const vd = () => h.req('POST', '/api/v1/verdict', { body: { handle: H.dave, origin: SITE }, token: '09'.repeat(32) });
    expect((await vd()).json.level).toBe('trusted'); // class stands…
    expect((await vd()).json.allow).toBe(false); // …but the override denies access
    expect((await h.req('GET', '/api/v1/snapshot', { token: tokens.dave })).json.override).toBe('denied');

    // 2. Owner override → restored
    t += 60;
    snap = h.snapshotRaw(h.keys.owner, {
      [H.alice]: { level: 'trusted' },
      [H.dave]: { level: 'trusted' }, // Owner's standing allow
      [H.carol]: { level: 'trusted' },
    }, 1);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.owner })).status).toBe(200);
    expect((await h.req('GET', '/api/v1/snapshot', { token: tokens.dave })).json.override).toBe('restored');
    // trust-health disclosure (06): dave stands on TWO live links here; alice on one
    expect((await h.req('GET', '/api/v1/snapshot', { token: tokens.dave })).json.sponsors).toBe(2);
    expect((await h.req('GET', '/api/v1/snapshot', { token: tokens.alice })).json.sponsors).toBe(1);

    // 2b. Owner withdraws the entry → the mod deny stands again (1-0)…
    t += 60;
    snap = h.snapshotRaw(h.keys.owner, { [H.alice]: { level: 'trusted' }, [H.carol]: { level: 'trusted' } }, 2);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.owner })).status).toBe(200);
    expect((await h.req('GET', '/api/v1/snapshot', { token: tokens.dave })).json.override).toBe('denied');
    // …and puts it back → restored is the FINAL standing verdict
    t += 60;
    snap = h.snapshotRaw(h.keys.owner, {
      [H.alice]: { level: 'trusted' },
      [H.dave]: { level: 'trusted' },
      [H.carol]: { level: 'trusted' },
    }, 3);
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.owner })).status).toBe(200);

    // 3. key rotation on alice → key-change event in the transcript
    t += 60;
    const aliceKey2 = testKey('alice-rotated'); // fresh key must rotate the pointer (D013)
    tokens.alice2 = await h.login(H.alice, aliceKey2);
    snap = h.snapshotRaw(aliceKey2, { [H.dave]: { level: 'trusted' } }, 1); // vouch survives rotation
    expect((await h.req('PUT', '/api/v1/snapshot', { body: snap, token: tokens.alice2 })).status).toBe(200);

    // 4. signed governance acts on carol: pause, then clear (the API A route
    // must refuse governance artifacts — members cannot inject pauses)
    const act = (key: typeof h.keys.mod1, op: 'pause' | 'clear', sub: string, until?: number): string =>
      signArtifact(
        {
          v: 1, type: 'message', kind: 'governance', site: SITE, published_at: t, op, sub,
          ...(until === undefined ? {} : { until }),
        },
        key
      );
    const sneaky = await h.req('POST', '/api/v1/messages', { body: await act(h.keys.mod1, 'pause', H.carol, t + 3600), token: tokens.alice });
    expect(sneaky.status).toBe(400); // right signature, wrong door (routing rule)
    const pause = await h.req('POST', '/api/v1/governance/actions', {
      body: await act(h.keys.mod1, 'pause', H.carol, t + 3600),
      token: '09'.repeat(32),
    });
    expect(pause.status).toBe(200);
    expect(pause.json.effect.spread.state).toBe('paused');
    const clear = await h.req('POST', '/api/v1/governance/actions', {
      body: await act(h.keys.mod1, 'clear', H.carol),
      token: '09'.repeat(32),
    });
    expect(clear.status).toBe(200);
    expect(clear.json.effect.spread.state).toBe('active');

    // re-POST of the identical pause is idempotent (the act IS the record)
    const dupe = await h.req('POST', '/api/v1/governance/actions', {
      body: await act(h.keys.mod1, 'pause', H.carol, t + 3600),
      token: '09'.repeat(32),
    });
    expect(dupe.status).toBe(200);
    expect(dupe.json.replay).toBe(true);
    expect(dupe.json.seq).toBe(pause.json.seq);

    // 5. a report lands too (evidence digests included, 06 #9)
    const report = signArtifact(
      {
        v: 1, type: 'message', kind: 'report', site: SITE, published_at: t,
        sub: H.dave, reason: 'test transcript report', evidence: ['a'.repeat(64)],
      },
      aliceKey2
    );
    expect((await h.req('POST', '/api/v1/messages', { body: report, token: tokens.alice2 })).status).toBe(200);

    // ---------- the replay: journal rows → FRESH database ----------
    const rows = journalRows(h.svc.db);
    const fresh = openDb(mkdtempSync(join(tmpdir(), 'wotcher-replay-')));
    for (const r of rows) {
      fresh
        .prepare(
          'INSERT INTO journal (seq, kind, handle, slot, signer_key_id, artifact, artifact_hash, ingested_at) VALUES (?,?,?,?,?,?,?,?)'
        )
        .run(r.seq, r.kind, r.handle, r.slot, r.signer_key_id, r.artifact, r.artifact_hash, r.ingested_at);
    }

    const now = t;
    const live = deriveState(h.svc.db, h.svc.cfg, now);
    const replay = deriveState(fresh, h.svc.cfg, now);

    // the transcript itself: acts, votes, overrides, key changes — identical
    expect(replay.gov.acts).toEqual(live.gov.acts);
    const liveFeed = live.feedView();
    const replayFeed = replay.feedView();
    expect(JSON.stringify(replayFeed.votes)).toBe(JSON.stringify(liveFeed.votes));
    expect(JSON.stringify(replayFeed.overrides)).toBe(JSON.stringify(liveFeed.overrides));
    expect(JSON.stringify(replayFeed.key_changes)).toBe(JSON.stringify(liveFeed.key_changes));
    expect(replayFeed.acts.map((a) => a.seq)).toEqual([
      ...(liveFeed.acts.map((a) => a.seq)),
    ]);
    expect(replayFeed.acts.length).toBe(2); // pause + clear, attributed and ordered
    expect(replay.reports.length).toBe(1);
    expect(replay.reports[0]!.report.evidence).toEqual(['a'.repeat(64)]); // digests survive
    expect(replay.keyChanges.map((k) => [k.handle, k.to])).toEqual([[H.alice, aliceKey2.keyId]]);

    // access decisions agree: dave restored by the Owner's standing allow;
    // carol's pause retired by the clear act
    const lEv = live.evaluate();
    const rEv = replay.evaluate();
    expect(rEv.subjects[H.dave]!.override).toBe('restored');
    expect(rEv.subjects[H.dave]!.access).toBe(lEv.subjects[H.dave]!.access);
    expect(rEv.subjects[H.carol]!.override).toBe(lEv.subjects[H.carol]!.override);
    expect(replay.vouchSpread(H.carol)).toEqual({ state: 'active' });
    // and nothing was silently dropped: same journal size, no tamper flags
    expect(replay.size).toBe(live.size);
    expect(replay.tamper).toEqual([]);
  });
});
