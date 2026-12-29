import { describe, expect, it } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { generateKey, isSnapshot } from '@wotcher/protocol';
import { H, harness } from './helpers.js';
import { createService } from '../src/service.js';
import { loadConfig } from '../src/config.js';
import { auditJournal } from '../src/journal.js';
import { deriveState } from '../src/state.js';
import { signCheckpoint, verifyCheckpoint } from '../src/checkpoint.js';

/**
 * THE PHASE 1 GATE — 08/1 (unforgeability, T2). Attacker profile: full
 * write access to the database FILE, full server source, NO service key,
 * NO code execution. Required outcome: nothing the attacker writes can
 * produce an accepted access decision (class/access) without a valid
 * client signature. The mechanic under test everywhere: verify-on-read —
 * the journal is only ever READ through signature verification.
 */

function openRaw(dir: string): DatabaseSync {
  return new DatabaseSync(join(dir, 'db', 'wotcher.sqlite'));
}

/** Honest baseline: owner vouches alice; alice vouches bob; carol is nobody's friend. */
async function baseline() {
  const t = await harness();
  const ownerToken = await t.login(H.owner, t.keys.owner);
  const aliceToken = await t.login(H.alice, t.keys.alice);
  await t.req('PUT', '/api/v1/snapshot', {
    token: ownerToken,
    body: t.snapshotRaw(t.keys.owner, { [H.alice]: { level: 'trusted' } }, 0),
  });
  await t.req('PUT', '/api/v1/snapshot', {
    token: aliceToken,
    body: t.snapshotRaw(t.keys.alice, { [H.bob]: { level: 'trusted' } }, 0),
  });
  t.svc.close();
  return t;
}

function evaluateAfter(t: Awaited<ReturnType<typeof baseline>>) {
  const svc = createService(t.cfgPath, { log: () => {} });
  const st = deriveState(svc.db, svc.cfg, Math.floor(Date.now() / 1000));
  return { svc, st, ev: st.evaluate() };
}

describe('T2: data-only writer cannot forge trust', () => {
  it('editing entry text in a stored snapshot makes it inert (seal breaks, voice reverts)', async () => {
    const t = await baseline();
    const db = openRaw(t.dir);
    const row = db
      .prepare("SELECT seq, artifact FROM journal WHERE kind = 'snapshot' AND handle = ?")
      .get(H.alice) as { seq: number; artifact: string };
    db.prepare('UPDATE journal SET artifact = ? WHERE seq = ?').run(
      row.artifact.replace('"trusted"', '"untrusted"'),
      row.seq
    );
    db.close();

    const { svc, st, ev } = evaluateAfter(t);
    expect(st.tamper.length).toBeGreaterThan(0); // LOUD: reported, not hidden
    // alice's voice is gone entirely — a broken seal is not a WEAKER voice
    expect(st.current.has(H.alice)).toBe(false);
    // owner's own snapshot unaffected: alice is still Trusted via owner…
    expect(ev!.subjects[H.alice].access).toBe(true);
    expect(ev!.subjects[H.alice].pointer).toBeNull(); // no voice → no pointer
    // …but bob's only path to the graph was alice's (now inert) edge: he is
    // not mentioned by any valid snapshot → disconnected, gets nothing (D004)
    expect(ev!.subjects[H.bob]).toBeUndefined();
    svc.close();
  });

  it('fixing artifact_hash over edited bytes changes nothing (seal > hash)', async () => {
    const t = await baseline();
    const db = openRaw(t.dir);
    const row = db
      .prepare("SELECT seq, artifact FROM journal WHERE kind = 'snapshot' AND handle = ?")
      .get(H.alice) as { seq: number; artifact: string };
    const edited = row.artifact.replace('"trusted"', '"untrusted"');
    const fixedHash = createHash('sha256').update(edited, 'utf8').digest('hex');
    db.prepare('UPDATE journal SET artifact = ?, artifact_hash = ? WHERE seq = ?').run(edited, fixedHash, row.seq);
    db.close();

    const { svc, st, ev } = evaluateAfter(t);
    expect(st.tamper.length).toBeGreaterThan(0);
    expect(st.current.has(H.alice)).toBe(false); // signature invalid, hash-confirmed or not
    // inert, not poisoned: bob is simply no longer mentioned by any valid
    // snapshot (alice's edited edge doesn't count even as a downgrade)
    expect(ev!.subjects[H.bob]).toBeUndefined();
    svc.close();
  });

  it("inserting a fabricated snapshot can't speak: unsigned or mis-signed rows are inert", async () => {
    const t = await baseline();
    const attacker = generateKey();
    const db = openRaw(t.dir);
    const maxSeq = (db.prepare('SELECT MAX(seq) AS m FROM journal').get() as { m: number }).m;
    const now = Math.floor(Date.now() / 1000);
    // (a) a hand-rolled "snapshot" trusting the attacker's handle, no real seal
    const fake = JSON.stringify({
      v: 1,
      type: 'snapshot',
      site: 'https://wot.example.net',
      base_slot: 0,
      published_at: now,
      entries: { 'attacker@example.com': { level: 'trusted' } },
      sig: 'AAAA..AAAA',
    });
    const fakeHash = createHash('sha256').update(fake, 'utf8').digest('hex');
    db.prepare(
      'INSERT INTO journal (seq, kind, handle, slot, signer_key_id, artifact, artifact_hash, ingested_at) VALUES (?,?,?,?,?,?,?,?)'
    ).run(maxSeq + 1, 'snapshot', 'victim-innocent@example.com', 1, attacker.keyId, fake, fakeHash, now);
    db.close();

    const { svc, st, ev } = evaluateAfter(t);
    expect(st.tamper.some((x) => x.reason.includes('jws') || x.reason.includes('seal'))).toBe(true);
    expect(ev!.subjects['attacker@example.com']?.access ?? false).toBe(false);
    expect(ev!.subjects['victim-innocent@example.com']?.access ?? false).toBe(false);
    // honest state still fully intact
    expect(ev!.subjects[H.bob].access).toBe(true);
    svc.close();
  });

  it('deleting journal rows breaks the checkpoint root (detectable), and boot refuses the gap', async () => {
    const t = await baseline();
    const db = openRaw(t.dir);
    db.prepare('DELETE FROM journal WHERE seq = 1').run();
    const report = auditJournal(db, () => null);
    db.close();
    expect(report.rootMismatchAt).not.toBeNull(); // the tree no longer matches what we signed

    // and a fresh boot refuses to pretend otherwise
    expect(() => createService(t.cfgPath, { log: () => {} })).toThrow(/gap|corruption/);
  });

  it('rolling back the pointer CACHE cannot change what the journal-derived state says', async () => {
    const t = await baseline();
    const db = openRaw(t.dir);
    const before = JSON.stringify([...deriveStateFrom(db, t).current.entries()].map(([h, v]) => [h, v.slot]));
    // attacker rewrites every cache column they can find
    db.prepare('UPDATE handles SET pointer_key_id = ?, prev_pointer_key_id = NULL, pointer_changed_at = 0').run(
      generateKey().keyId
    );
    const st = deriveStateFrom(db, t);
    expect(JSON.stringify([...st.current.entries()].map(([h, v]) => [h, v.slot]))).toBe(before);
    db.close();
  });

  it("an attacker-signed checkpoint is refused by the client's verifier (no service key ⇒ no attestation)", async () => {
    const t = await baseline();
    const svc = createService(t.cfgPath, { log: () => {} });
    const rogue = generateKey();
    const db = openRaw(t.dir);
    const size = (db.prepare('SELECT MAX(size) AS m FROM checkpoints').get() as { m: number }).m;
    const { root } = db.prepare('SELECT root FROM checkpoints WHERE size = ?').get(size) as { root: string };
    db.close();
    const now = Math.floor(Date.now() / 1000);
    // even a checkpoint carrying the TRUE (size, root) fails if it isn't
    // signed by this service key: attestation is the signature, not the bytes
    const rogueCp = signCheckpoint(
      { v: 1, typ: 'checkpoint', iss: rogue.keyId, size, root, time: now },
      rogue
    );
    // shape-valid, well-signed — but NOT by this service key: the client check fails
    expect(() => verifyCheckpoint(rogueCp, svc.serviceKey.keyId)).toThrow(/iss/);
    // and a valid shape signed by the attacker never validates against the rogue key as service
    expect(() => verifyCheckpoint(rogueCp, generateKey().keyId)).toThrow();
    svc.close();
  });

  it('the DB file contains nothing signable: no service key, no grant secret (08 T11 "dump mints nothing")', async () => {
    const t = await baseline();
    const svc = createService(t.cfgPath, { log: () => {} });
    const secrets = [
      Buffer.from(svc.serviceKey.secretKey).toString('hex'),
      svc.grantSecret.toString('hex'),
      svc.serviceToken.toString('hex'),
    ];
    const db = openRaw(t.dir);
    const texts: string[] = [
      ...(db.prepare('SELECT artifact AS a FROM journal').all() as { a: string }[]).map((r) => r.a),
      ...(db.prepare('SELECT artifact AS a FROM checkpoints').all() as { a: string }[]).map((r) => r.a),
      ...(db.prepare("SELECT value AS a FROM meta WHERE key != 'audit_salt'").all() as { a: string }[]).map((r) => r.a),
      ...(db.prepare('SELECT token_hash AS a FROM sessions').all() as { a: string }[]).map((r) => r.a),
    ];
    db.close();
    const corpus = texts.join('\n');
    for (const secret of secrets) expect(corpus).not.toContain(secret);
    svc.close();
  });

  it('a forged SESSION row is the credential-theft class, not a forging class: the seal still governs', async () => {
    // DB-writer can insert a sessions row (≈ stole a session); they still
    // cannot seal as anyone but themselves. The publish lands as THEIR key
    // sealing the handle — pointer flip + key-change on the mod query (T13
    // machinery), never the victim's voice (T2 property).
    const t = await baseline();
    const db = openRaw(t.dir);
    const now = Math.floor(Date.now() / 1000);
    const attacker = generateKey();
    const token = 'f'.repeat(43);
    db.prepare(
      'INSERT INTO sessions (token_hash, chain_id, handle, origin, key_claim, generation, issued_at, expires_at, status) VALUES (?,?,?,?,?,?,?,?,?)'
    ).run(createHash('sha256').update(token).digest('hex'), 'forged-chain', H.alice, 'https://wot.example.net', attacker.keyId, 0, now, now + 900, 'active');
    db.close();

    const svc = createService(t.cfgPath, { log: () => {} });
    const attackerSnapshot = (await import('@wotcher/protocol')).signArtifact(
      {
        v: 1,
        type: 'snapshot',
        site: 'https://wot.example.net',
        base_slot: 1, // attacker read the real slot; CAS itself is not what stops forgery
        published_at: now,
        entries: { 'attacker@example.com': { level: 'trusted' } },
      },
      attacker
    );
    const put = await svc.app.request('/api/v1/snapshot', {
      method: 'PUT',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'text/plain' },
      body: attackerSnapshot,
    });
    expect(put.status).toBe(200); // accepted — write path indifferent (D010)
    const st = deriveState(svc.db, svc.cfg, now);
    const ev = st.evaluate();
    // the attacker now SPEAKS for alice's handle (pointer flip) — this is T13
    // territory by construction; what they never did is acquire alice's key
    expect(st.current.get(H.alice)!.signerKeyId).toBe(attacker.keyId);
    expect(isSnapshot(st.current.get(H.alice)!.snapshot)).toBe(true);
    // the derived graph sees the flip too: alice's pointer is now the attacker
    expect(ev.subjects[H.alice].pointer).toBe(attacker.keyId);
    // and everything they said carries only their own standing, sealed by them
    const kc = st.keyChanges.find((k) => k.handle === H.alice);
    expect(kc?.to).toBe(attacker.keyId); // loud on the mod read path (D013)
    svc.close();
  });
});

function deriveStateFrom(db: DatabaseSync, t: Awaited<ReturnType<typeof baseline>>) {
  return deriveState(db, loadConfig(t.cfgPath), Math.floor(Date.now() / 1000));
}
