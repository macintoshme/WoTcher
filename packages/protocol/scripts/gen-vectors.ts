/**
 * Generate the committed test vectors (Phase 0). All keys are derived from
 * public literal seeds prefixed "WOT TEST ONLY" — never real identities.
 * Run: npm run vectors:gen
 */
import { fileURLToPath } from 'node:url';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { canonicalize } from '../src/canonical.js';
import { generateKey, signBytes, type KeyPair } from '../src/keys.js';
import { signArtifact } from '../src/build.js';
import { canonicalBytes, jwsSign } from '../src/jws.js';
import { b64uEncode, concatBytes, utf8 } from '../src/bytes.js';

const SITE = 'https://wot.example.net';
const NOW = 1_735_372_800;
const OUT_DIR = fileURLToPath(new URL('../test-vectors/', import.meta.url));

function testKey(label: string): KeyPair {
  return generateKey(new Uint8Array(createHash('sha256').update(`WOT TEST ONLY ${label}`).digest()));
}

const K = {
  owner: testKey('owner'),
  mod1: testKey('mod1'),
  mod2: testKey('mod2'),
  alice: testKey('alice'),
  bob: testKey('bob'),
  carol: testKey('carol'),
  dave: testKey('dave'),
  erin: testKey('erin'),
  ring1: testKey('ring1'),
  ring2: testKey('ring2'),
  ring3: testKey('ring3'),
};
const H = {
  owner: 'owner@example.net',
  mod1: 'mod1@example.net',
  mod2: 'mod2@example.net',
  alice: 'alice@example.com',
  bob: 'bob@example.com',
  carol: 'carol@example.com',
  dave: 'dave@example.com',
  erin: 'erin@example.com',
  ring1: 'ring1@example.net',
  ring2: 'ring2@example.net',
  ring3: 'ring3@example.net',
};

type Entries = Record<string, { level: string; since?: number }>;

interface SnapshotDef {
  v: 1;
  type: 'snapshot';
  site: string;
  base_slot: number;
  published_at: number;
  entries: Entries;
}

function snapshotDef(entries: Entries = {}, over: Partial<SnapshotDef> = {}): SnapshotDef {
  return { v: 1, type: 'snapshot', site: SITE, base_slot: 0, published_at: NOW, entries, ...over };
}

const snap = (key: KeyPair, entries: Entries = {}, over: Partial<SnapshotDef> = {}): string =>
  signArtifact(snapshotDef(entries, over), key);

/** Sign a definition the normal schemas would REJECT (for negative vectors:
 * the seal is computed over exactly the bytes, so the reject must come from
 * the schema layer, not from a signer-side accident). */
function manualSign(definition: unknown, key: KeyPair): string {
  const sig = jwsSign(canonicalBytes(definition), key.keyId, key.secretKey);
  return canonicalize({ ...(definition as Record<string, unknown>), sig }) as string;
}

const write = (name: string, vector: unknown): void => {
  writeFileSync(join(OUT_DIR, `${name}.json`), `${JSON.stringify(vector, null, 2)}\n`);
};

const artifactVector = (name: string, description: string, expect: { valid: boolean; code?: string }, raw: string) =>
  write(name, { description: `${description} (TEST ONLY)`, kind: 'artifact', expect, origin: SITE, now: NOW, raw });

const evalVector = (
  name: string,
  description: string,
  snapshots: { who: keyof typeof K & string; handle: string; entries?: Entries; over?: Partial<SnapshotDef> }[],
  config: { owner: string; moderators: string[]; anchors?: string[]; spreadGate?: string[]; spreadGatePairs?: [string, string][]; revoked?: string[] },
  subjects: Record<string, unknown>
) =>
  write(name, {
    description: `${description} (TEST ONLY)`,
    kind: 'eval',
    now: NOW,
    origin: SITE,
    config,
    snapshots: snapshots.map(({ who, handle, entries, over }) => ({ handle, raw: snap(K[who], entries ?? {}, over ?? {}) })),
    expect: { subjects },
  });

// --------------------------------------------------------------------- run

rmSync(OUT_DIR, { recursive: true, force: true });
mkdirSync(OUT_DIR, { recursive: true });

/* -------- artifacts -------- */

const valid = snap(K.owner, {
  [H.bob]: { level: 'trusted', since: NOW - 1000 },
  [H.carol]: { level: 'poor-judgement' },
  [K.ring1.keyId]: { level: 'trusted' },
});
artifactVector('01-snapshot-valid', 'canonical snapshot with mixed entry kinds verifies', { valid: true }, valid);

{
  const o = JSON.parse(valid) as Record<string, unknown>;
  const s = o.sig as string;
  o.sig = s.slice(0, -1) + (s.endsWith('A') ? 'B' : 'A');
  artifactVector('02-snapshot-broken-seal', 'one flipped signature character', { valid: false, code: 'jws' }, JSON.stringify(o));
}
{
  const o = JSON.parse(valid) as { entries: Entries };
  o.entries[H.bob] = { level: 'untrusted' };
  artifactVector('03-snapshot-tampered-entry', 'entry level edited after sealing', { valid: false, code: 'jws' }, JSON.stringify(o));
}
{
  const o = JSON.parse(valid) as Record<string, unknown>;
  o.foo = 1;
  artifactVector('04-snapshot-unknown-field', 'unknown field rejected (05 rule 4)', { valid: false, code: 'schema' }, JSON.stringify(o));
}
artifactVector(
  '05-snapshot-duplicate-key',
  'duplicate JSON keys rejected (parser-confusion defense)',
  { valid: false, code: 'parse' },
  valid.replace('"base_slot":0,', '"base_slot":0,"base_slot":0,')
);
{
  const def = snapshotDef();
  const payload = canonicalBytes(def);
  const headerB64 = b64uEncode(utf8(canonicalize({ alg: 'HS256', b64: false, kid: K.owner.keyId }) as string));
  const sig = signBytes(concatBytes(utf8(`${headerB64}.`), payload), K.owner.secretKey);
  artifactVector(
    '06-snapshot-bad-alg',
    'alg other than Ed25519 invalid even with a valid signature (05 rule 2)',
    { valid: false, code: 'jws' },
    canonicalize({ ...def, sig: `${headerB64}..${b64uEncode(sig)}` }) as string
  );
}
{
  const o = JSON.parse(valid) as Record<string, unknown>;
  o.sig = `${o.sig as string}==`;
  artifactVector('07-snapshot-bad-b64', 'padded (non-JWS) base64url rejected', { valid: false, code: 'jws' }, JSON.stringify(o));
}
artifactVector(
  '08-snapshot-negative-slot',
  'negative base_slot rejected',
  { valid: false, code: 'schema' },
  manualSign(snapshotDef({}, { base_slot: -1 }), K.owner)
);
artifactVector(
  '09-snapshot-bad-level',
  'unknown trust level rejected',
  { valid: false, code: 'schema' },
  manualSign(snapshotDef({ [H.bob]: { level: 'friendly' } }), K.owner)
);
artifactVector(
  '10-snapshot-case-variant-handle',
  'non-normalized handle key rejected — case variants are impersonation (D014)',
  { valid: false, code: 'schema' },
  manualSign(snapshotDef({ 'Bob@Example.com': { level: 'trusted' } }), K.owner)
);
write('11-snapshot-wrong-origin', {
  description: 'artifact sealed for another origin is rejected against this site (TEST ONLY)',
  kind: 'artifact',
  expect: { valid: false, code: 'origin-mismatch' },
  origin: SITE,
  now: NOW,
  raw: snap(K.owner, {}, { site: 'https://elsewhere.example.org' }),
});
artifactVector(
  '12-snapshot-stale',
  'published_at older than now-24h rejected',
  { valid: false, code: 'time-window' },
  snap(K.owner, {}, { published_at: NOW - 87_000 })
);
artifactVector(
  '13-snapshot-future',
  'published_at beyond now+5m rejected',
  { valid: false, code: 'time-window' },
  snap(K.owner, {}, { published_at: NOW + 3_600 })
);
{
  const many: Entries = {};
  for (let i = 0; i < 1025; i++) many[`user${i}@example.com`] = { level: 'trusted' };
  artifactVector(
    '14-snapshot-too-many-entries',
    'entries over the protocol cap rejected even with a valid seal',
    { valid: false, code: 'schema' },
    manualSign(snapshotDef(many), K.owner)
  );
}
{
  const def = {
    v: 1, type: 'message', kind: 'report', site: SITE, published_at: NOW,
    sub: H.dave,
    reason: 'posted coordinated spam links',
    evidence: [createHash('sha256').update('TEST ONLY evidence blob').digest('hex')],
    links: ['https://example.org/spam'],
  };
  artifactVector('15-message-report-valid', 'signed attributed report verifies', { valid: true }, manualSign(def, K.alice));
}
artifactVector(
  '16-message-report-oversize',
  'report reason over 4 KiB rejected',
  { valid: false, code: 'schema' },
  manualSign({ v: 1, type: 'message', kind: 'report', site: SITE, published_at: NOW, sub: H.dave, reason: 'x'.repeat(5000) }, K.alice)
);
artifactVector(
  '17-message-report-bad-evidence',
  'non-hex evidence reference rejected',
  { valid: false, code: 'schema' },
  manualSign({ v: 1, type: 'message', kind: 'report', site: SITE, published_at: NOW, sub: H.dave, reason: 'r', evidence: ['nothex'] }, K.alice)
);
{
  const def = { v: 1, type: 'message', kind: 'revocation', site: SITE, published_at: NOW, target: K.ring3.keyId, reason: 'compromised' };
  artifactVector('18-message-revocation-valid', 'key revocation verifies', { valid: true }, manualSign(def, K.carol));
}
artifactVector(
  '19-message-revocation-bad-target',
  'revocation target must be a key id, not a handle',
  { valid: false, code: 'schema' },
  manualSign({ v: 1, type: 'message', kind: 'revocation', site: SITE, published_at: NOW, target: H.dave, reason: 'compromised' }, K.carol)
);
artifactVector(
  '20-message-bad-kind',
  'unknown message kind rejected',
  { valid: false, code: 'schema' },
  manualSign({ v: 1, type: 'message', kind: 'nom', site: SITE, published_at: NOW, sub: H.dave, reason: 'r' }, K.alice)
);

/* -------- graph evaluation (04) -------- */

const cfg = (over: Record<string, unknown> = {}) => ({ owner: K.owner.keyId, moderators: [K.mod1.keyId, K.mod2.keyId], ...over });

evalVector('30-eval-roots', 'Owner/Moderator config keys are roots with bound handles',
  [
    { who: 'owner', handle: H.owner },
    { who: 'mod1', handle: H.mod1 },
    { who: 'mod2', handle: H.mod2 },
  ],
  cfg(),
  {
    [H.owner]: { class: 'owner', access: true, vouchCapable: true, override: 'none' },
    [H.mod1]: { class: 'moderator', access: true, vouchCapable: true },
    [H.mod2]: { class: 'moderator', access: true, vouchCapable: true },
  });

evalVector('31-eval-chain-depth', 'class propagates any chain length (no depth limit, 04)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.alice]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice, entries: { [H.bob]: { level: 'trusted' } } },
    { who: 'bob', handle: H.bob, entries: { [H.carol]: { level: 'trusted' } } },
  ],
  cfg(),
  { [H.alice]: { class: 'trusted', access: true }, [H.bob]: { class: 'trusted' }, [H.carol]: { class: 'trusted', access: true, vouchCapable: true } });

evalVector('32-eval-ring-disconnected', 'a closed vouching ring gets nothing (T1 core, D014 included)',
  [
    { who: 'owner', handle: H.owner },
    { who: 'ring1', handle: H.ring1, entries: { [H.ring2]: { level: 'trusted' } } },
    { who: 'ring2', handle: H.ring2, entries: { [H.ring3]: { level: 'trusted' } } },
    { who: 'ring3', handle: H.ring3, entries: { [H.ring1]: { level: 'trusted' } } },
  ],
  cfg(),
  {
    [H.ring1]: { class: null, access: false, vouchCapable: false },
    [H.ring2]: { class: null, access: false },
    [H.ring3]: { class: null, access: false },
  });

evalVector('33-eval-pj-no-spread', 'PoorJudgement is in the room but cannot spread access (04)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.erin]: { level: 'poor-judgement' } } },
    { who: 'erin', handle: H.erin, entries: { [H.bob]: { level: 'trusted' } } },
  ],
  cfg(),
  { [H.erin]: { class: 'poor-judgement', access: true, vouchCapable: false }, [H.bob]: { class: null, access: false } });

evalVector('34-eval-untrusted-poison', 'sole Untrusted vote from a capable issuer denies access (04)',
  [{ who: 'owner', handle: H.owner, entries: { [H.dave]: { level: 'untrusted' } } }],
  cfg(),
  { [H.dave]: { class: 'untrusted', access: false, vouchCapable: false } });

evalVector('35-eval-max-vouch', 'strongest single vouch wins when capable issuers disagree (max, not average)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.alice]: { level: 'trusted' }, [H.bob]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice, entries: { [H.dave]: { level: 'untrusted' } } },
    { who: 'bob', handle: H.bob, entries: { [H.dave]: { level: 'trusted' } } },
  ],
  cfg(),
  { [H.dave]: { class: 'trusted', override: 'none', access: true } });

evalVector('36-eval-mod-single-deny', 'one mod Untrusted entry excludes instantly, fail-closed (04/T4)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.alice]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice, entries: { [H.dave]: { level: 'trusted' } } },
    { who: 'mod1', handle: H.mod1, entries: { [H.dave]: { level: 'untrusted' } } },
  ],
  cfg(),
  { [H.dave]: { class: 'trusted', override: 'denied', access: false, vouchCapable: false } });

evalVector('37-eval-mod-tie', 'a tie does NOT lift an exclusion: 1-0 out, 1-1 still out (fail-closed, 04)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.alice]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice, entries: { [H.dave]: { level: 'trusted' } } },
    { who: 'mod1', handle: H.mod1, entries: { [H.dave]: { level: 'untrusted' } } },
    { who: 'mod2', handle: H.mod2, entries: { [H.dave]: { level: 'trusted' } } },
  ],
  cfg(),
  { [H.dave]: { class: 'trusted', override: 'denied', access: false } });

evalVector('38-eval-mod-majority-deny', 'two mod denials override a graph-trusted subject (owner neutral)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.alice]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice, entries: { [H.dave]: { level: 'trusted' } } },
    { who: 'mod1', handle: H.mod1, entries: { [H.dave]: { level: 'untrusted' } } },
    { who: 'mod2', handle: H.mod2, entries: { [H.dave]: { level: 'untrusted' } } },
  ],
  cfg(),
  { [H.dave]: { class: 'trusted', override: 'denied', access: false } });

evalVector('39-eval-mod-majority-restore', 'flipped mod majority restores access even over a Trusted issuer denial (04)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.alice]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice, entries: { [H.dave]: { level: 'untrusted' } } },
    { who: 'mod1', handle: H.mod1, entries: { [H.dave]: { level: 'trusted' } } },
    { who: 'mod2', handle: H.mod2, entries: { [H.dave]: { level: 'trusted' } } },
  ],
  cfg(),
  // mod allow entries are ALSO graph edges, so max() lifts the class here;
  // the interesting fact is override=restored → access despite alice's ban
  { [H.dave]: { class: 'trusted', override: 'restored', access: true } });

evalVector('40-eval-owner-unilateral', 'Owner vote dominates mod majority (unilateral override, 04)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.dave]: { level: 'trusted' } } },
    { who: 'mod1', handle: H.mod1, entries: { [H.dave]: { level: 'untrusted' } } },
    { who: 'mod2', handle: H.mod2, entries: { [H.dave]: { level: 'untrusted' } } },
  ],
  cfg(),
  { [H.dave]: { override: 'restored', access: true } });

evalVector('41-eval-spread-gate', 'gated handle stores words but its edges do not spread (D018)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.alice]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice, entries: { [H.bob]: { level: 'trusted' } } },
  ],
  cfg({ spreadGate: [H.alice] }),
  { [H.alice]: { class: 'trusted', access: true, vouchCapable: false }, [H.bob]: { class: null, access: false } });

evalVector('42-eval-revoked-key', 'revoked signer: their words stop counting on sight (05)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.alice]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice, entries: { [H.bob]: { level: 'trusted' } } },
  ],
  cfg({ revoked: [K.alice.keyId] }),
  { [H.alice]: { class: 'trusted', access: true }, [H.bob]: { class: null, access: false } });

evalVector('43-eval-anchor-root', 'anchor keys root the graph as Trusted (no vote), D020',
  [
    { who: 'owner', handle: H.owner },
    { who: 'carol', handle: H.carol, entries: { [H.bob]: { level: 'trusted' } } },
  ],
  cfg({ anchors: [K.carol.keyId] }),
  { [H.carol]: { class: 'trusted', access: true }, [H.bob]: { class: 'trusted', access: true } });

evalVector('44-eval-key-id-entry', 'entry addressing a key id reaches the bound handle (pointer resolution)',
  [
    { who: 'owner', handle: H.owner, entries: { [K.alice.keyId]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice },
  ],
  cfg(),
  { [H.alice]: { class: 'trusted', access: true } });

evalVector('45-eval-pair-gate', 'directed spread gates (D022): a paused edge holds while existing edges keep class; a second sponsor rescues',
  [
    { who: 'owner', handle: H.owner, entries: { [H.alice]: { level: 'trusted' } } },
    { who: 'alice', handle: H.alice, entries: { [H.dave]: { level: 'trusted' }, [H.erin]: { level: 'trusted' }, [H.carol]: { level: 'trusted' } } },
    { who: 'mod1', handle: H.mod1, entries: { [H.carol]: { level: 'trusted' } } },
  ],
  // alice is spread-paused: propagation to the fresh targets (erin, carol)
  // is held; dave (pre-pause edge) keeps standing; carol lands via mod1.
  cfg({ spreadGatePairs: [[H.alice, H.erin], [H.alice, H.carol]] }),
  {
    [H.dave]: { class: 'trusted', access: true },
    [H.erin]: { class: null, access: false, vouchCapable: false },
    [H.carol]: { class: 'trusted', access: true },
  });

evalVector('49-eval-owner-vouch-not-override', 'Owner vouch with mods silent is a graph edge, not a governance override (display stays none)',
  [
    { who: 'owner', handle: H.owner, entries: { [H.dave]: { level: 'trusted' } } },
    { who: 'mod1', handle: H.mod1 }, // silent, not absent-by-config: still none
  ],
  cfg(),
  { [H.dave]: { class: 'trusted', override: 'none', access: true } });

/* -------- governance actions (D018/D022) -------- */

{
  const def = {
    v: 1, type: 'message', kind: 'governance', site: SITE, published_at: NOW,
    op: 'pause', sub: H.dave, until: NOW + 7 * 86400,
  };
  artifactVector('46-message-governance-pause-valid', 'mod pause act with absolute end verifies', { valid: true }, manualSign(def, K.mod1));
}
{
  const def = {
    v: 1, type: 'message', kind: 'governance', site: SITE, published_at: NOW,
    op: 'clear', sub: K.dave.keyId,
  };
  artifactVector('47-message-governance-clear-valid', 'clear act (no until, key-id sub) verifies', { valid: true }, manualSign(def, K.owner));
}
artifactVector(
  '48-message-governance-pause-no-until',
  "pause without an end time is rejected (pauses must self-expire, D018)",
  { valid: false, code: 'schema' },
  manualSign({ v: 1, type: 'message', kind: 'governance', site: SITE, published_at: NOW, op: 'pause', sub: H.dave }, K.mod1)
);

/* -------- CAS -------- */

write('50-cas-ledger', {
  description: 'slot CAS: first publish, stale retry, future claim, normal advance',
  kind: 'cas',
  ops: [
    [H.bob, 0, 'slot:1'],
    [H.bob, 0, 'stale'],
    [H.bob, 5, 'future'],
    [H.bob, 1, 'slot:2'],
  ],
});

console.log(`wrote vectors to ${OUT_DIR}`);
