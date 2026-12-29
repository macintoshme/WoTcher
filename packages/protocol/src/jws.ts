import { b64uDecode, b64uEncode, concatBytes, fromUtf8, utf8 } from './bytes.js';
import { canonicalize } from './canonical.js';
import { publicKeyFromKeyId, signBytes, verifySignature } from './keys.js';
import { VerifyError } from './errors.js';
import { strictParse } from './strict-json.js';

/**
 * Detached Ed25519 JWS (05 rule 2): JWS Unencoded Detached Content per
 * RFC 7515 §3 / Appendix F.
 *
 *   protected header: {"alg":"Ed25519","b64":false,"kid":"wot1..."}
 *   signature input:  ASCII(b64u(header)) || 0x2E || payload bytes
 *   transmitted sig:  `${b64u(header)}..${b64u(signature)}` (empty middle =
 *                     detached payload; payload = canonical JSON of the
 *                     artifact minus `sig`, supplied by the caller)
 *
 * The kid inside the (signed) header makes artifacts self-contained and
 * self-verifying (05 rule 3), and `alg != Ed25519` is invalid — no
 * negotiation (05 rule 2).
 */
export const JWS_ALG = 'Ed25519' as const;

export interface JwsHeader {
  alg: typeof JWS_ALG;
  b64: false;
  kid: string;
}

/** Canonical bytes the signature commits to (05 rule 1). */
export function canonicalBytes(value: unknown): Uint8Array {
  const text = canonicalize(value);
  if (text === undefined) throw new VerifyError('schema', 'value not canonicalizable (undefined/NaN/±Infinity)');
  return utf8(text);
}

export function jwsSign(payload: Uint8Array, kid: string, secretKey: Uint8Array): string {
  const header: JwsHeader = { alg: JWS_ALG, b64: false, kid };
  const headerB64 = b64uEncode(utf8(canonicalize(header) as string));
  const sig = signBytes(concatBytes(utf8(`${headerB64}.`), payload), secretKey);
  return `${headerB64}..${b64uEncode(sig)}`;
}

export interface JwsSignerInfo {
  kid: string;
  publicKey: Uint8Array;
}

/** Verify the envelope over `payload`; throws VerifyError('jws'). */
export function jwsVerify(jws: string, payload: Uint8Array): JwsSignerInfo {
  const parts = jws.split('.');
  if (parts.length !== 3 || parts[1] !== '') {
    throw new VerifyError('jws', 'expected detached JWS "header..signature"');
  }
  const [headerB64, , sigB64] = parts;

  let headerBytes: Uint8Array;
  let signature: Uint8Array;
  try {
    headerBytes = b64uDecode(headerB64);
    signature = b64uDecode(sigB64);
  } catch (e) {
    throw new VerifyError('jws', (e as Error).message);
  }
  if (signature.length !== 64) {
    throw new VerifyError('jws', `signature must be 64 bytes, got ${signature.length}`);
  }

  let header: unknown;
  try {
    header = strictParse(fromUtf8(headerBytes), 4096);
  } catch (e) {
    throw new VerifyError('jws', `malformed header: ${(e as Error).message}`);
  }
  // header itself must be canonical (variant defense) and strictly shaped
  if (canonicalize(header) !== fromUtf8(headerBytes)) {
    throw new VerifyError('jws', 'non-canonical JWS header');
  }
  const h = header as Record<string, unknown>;
  const keys = Object.keys(h);
  if (keys.length !== 3 || keys[0] !== 'alg' || keys[1] !== 'b64' || keys[2] !== 'kid') {
    throw new VerifyError('jws', 'header must contain exactly alg, b64, kid');
  }
  if (h.alg !== JWS_ALG) throw new VerifyError('jws', `alg must be ${JWS_ALG}, got ${JSON.stringify(h.alg)}`);
  if (h.b64 !== false) throw new VerifyError('jws', 'b64 must be false (detached payload)');
  if (typeof h.kid !== 'string') throw new VerifyError('jws', 'kid must be a string');

  const publicKey = publicKeyFromKeyId(h.kid);
  if (!publicKey) throw new VerifyError('jws', 'kid is not a valid wot1 key id');

  const signingInput = concatBytes(utf8(`${headerB64}.`), payload);
  if (!verifySignature(signature, signingInput, publicKey)) {
    throw new VerifyError('jws', 'seal broken (signature invalid over canonical bytes)');
  }
  return { kid: h.kid, publicKey };
}
