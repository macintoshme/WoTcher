import { describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import { createHash } from 'node:crypto';
import { canonicalize } from '../src/canonical.js';
import { generateKey, type KeyPair } from '../src/keys.js';
import { signArtifact } from '../src/build.js';
import { verifyArtifact, TIME_FUTURE_SECONDS } from '../src/verify.js';
import { normalizeHandle } from '../src/normalize.js';
import { VerifyError } from '../src/errors.js';
import { strictParse } from '../src/strict-json.js';
import { b64uDecode, b64uEncode, utf8 } from '../src/bytes.js';

const SITE = 'https://wot.example.net';
const NOW = 1_735_372_800;
const key = (label: string): KeyPair =>
  generateKey(new Uint8Array(createHash('sha256').update(`WOT TEST ONLY ${label}`).digest()));

function snapshotDefinition(seed: {
  entries: Record<string, { level: 'untrusted' | 'poor-judgement' | 'trusted' }>;
  base_slot: number;
  published_at: number;
}) {
  return {
    v: 1 as const,
    type: 'snapshot' as const,
    site: SITE,
    base_slot: seed.base_slot,
    published_at: seed.published_at,
    entries: seed.entries,
  };
}

/** entry keys: normalized handles or key ids — generators that respect the wire rules */
const handleArb = fc
  .tuple(
    fc.stringOf(fc.constantFrom(...'abcdefghijklmnopqrstuvwxyz0123456789._+-'.split('')), { minLength: 1, maxLength: 20 }),
    fc.stringOf(fc.constantFrom(...'abcdefghijklmnopqrstuvwxyz0123456789'.split('')), { minLength: 1, maxLength: 12 })
  )
  .map(([l, d]) => normalizeHandle(`${l}@${d}.example.com`))
  .filter((h): h is string => h !== null && Object.keys(h).length > 0);

const levelArb = fc.constantFrom('untrusted' as const, 'poor-judgement' as const, 'trusted' as const);

const entriesArb = fc.dictionary(handleArb, fc.record({ level: levelArb }), { maxSize: 12 });

const defArb = fc.record({
  entries: entriesArb,
  base_slot: fc.nat({ max: 1_000_000 }),
  published_at: fc.integer({ min: NOW - 3600, max: NOW + TIME_FUTURE_SECONDS }),
});

describe('sign → verify round trip (Phase 0 gate, property form)', () => {
  it('every schema-valid snapshot definition signs and verifies', () => {
    fc.assert(
      fc.property(defArb, (def) => {
        const k = key('prop-signer');
        const raw = signArtifact(snapshotDefinition(def), k);
        const { artifact, signer } = verifyArtifact(raw, { now: NOW, origin: SITE });
        expect(signer.kid).toBe(k.keyId);
        expect(artifact.type).toBe('snapshot');
        return true;
      }),
      { numRuns: 200 }
    );
  });

  it('verification commits to CANONICAL bytes: any RFC-8785-equivalent text validates', () => {
    // whitespace + key order are transport concerns, not signature inputs (05 rule 1)
    fc.assert(
      fc.property(defArb, fc.boolean(), (def, prettyPrint) => {
        const k = key('prop-transport');
        const raw = signArtifact(snapshotDefinition(def), k);
        const obj = strictParse(raw) as Record<string, unknown>;
        const reserialized = prettyPrint ? JSON.stringify(obj, null, 3) : ` ${JSON.stringify(obj)} `;
        verifyArtifact(reserialized, { now: NOW, origin: SITE }); // must not throw
        return true;
      }),
      { numRuns: 50 }
    );
  });

  it('canonicalization is idempotent (RFC 8785 stability)', () => {
    fc.assert(
      fc.property(defArb, (def) => {
        const once = canonicalize(def) as string;
        const twice = canonicalize(strictParse(once)) as string;
        expect(twice).toBe(once);
        return true;
      }),
      { numRuns: 100 }
    );
  });

  it('any single-character corruption of the seal is rejected (never silently accepted)', () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 200 }), (idx) => {
        const k = key('prop-seal');
        const raw = signArtifact(snapshotDefinition({ entries: {}, base_slot: 0, published_at: NOW }), k);
        const sig = (strictParse(raw) as { sig: string }).sig;
        if (idx >= sig.length) return true;
        const mutated = sig[idx] === 'A' ? 'B' : 'A';
        const tampered = raw.replace(sig, sig.slice(0, idx) + mutated + sig.slice(idx + 1));
        try {
          verifyArtifact(tampered, { now: NOW, origin: SITE });
          return false; // must never verify
        } catch (e) {
          return e instanceof VerifyError && e.code === 'jws';
        }
      }),
      { numRuns: 200 }
    );
  });

  it('a sealed artifact from one key never verifies as another kid (kid is signed)', () => {
    const a = key('kid-a');
    const b = key('kid-b');
    const raw = signArtifact(snapshotDefinition({ entries: {}, base_slot: 3, published_at: NOW }), a);
    const { signer } = verifyArtifact(raw, { now: NOW });
    expect(signer.kid).toBe(a.keyId);
    // swap the kid inside the header → seal breaks (header is signed)
    const [headerB64, , sigB64] = (strictParse(raw) as { sig: string }).sig.split('.');
    const header = JSON.parse(new TextDecoder().decode(b64uDecode(headerB64)));
    header.kid = b.keyId;
    const forged = `${b64uEncode(utf8(canonicalize(header)!))}..${sigB64}`;
    const tampered = (raw as string).replace((strictParse(raw) as { sig: string }).sig, forged);
    expect(() => verifyArtifact(tampered, { now: NOW })).toThrow(VerifyError);
  });
});
