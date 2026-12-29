import { canonicalize } from './canonical.js';
import { artifactNoSigSchema } from './schema.js';
import { canonicalBytes, jwsSign } from './jws.js';
import type { KeyPair } from './keys.js';

/**
 * The signing path — deliberately thin and independent of the verification
 * path beyond shared primitives (the Phase 0 gate is that an artifact built
 * here verifies only through the canonical-bytes + JWS rules, nothing else).
 *
 * Input: an artifact definition WITHOUT `sig` (e.g.
 * `{ v:1, type:'snapshot', site, base_slot, published_at, entries }`).
 * Output: the full artifact as canonical JSON text (RFC 8785), so what is
 * stored/transmitted is byte-deterministic.
 */
export function signArtifact(definition: unknown, key: KeyPair): string {
  const parsed = artifactNoSigSchema.parse(definition); // strict; rejects bad input early
  const payload = canonicalBytes(parsed);
  const sig = jwsSign(payload, key.keyId, key.secretKey);
  const text = canonicalize({ ...parsed, sig });
  if (text === undefined) throw new Error('artifact did not canonicalize (impossible post-schema)');
  return text;
}
