import * as ed from '@noble/ed25519';
import { bech32 } from '@scure/base';
import { createHash } from 'node:crypto';

/**
 * Identity keys (03): Ed25519. Key ids are bech32: "wot1<5-bit words of
 * the 32-byte public key>". Wire rule: JWS `kid` carries the key id, so
 * every artifact is self-contained and self-verifying (05 rule 3).
 *
 * @noble/ed25519 v2 needs a sync SHA-512 adapter for the sync sign/verify
 * paths; Node's crypto provides it.
 */
ed.etc.sha512Sync = (...m: Uint8Array[]) =>
  createHash('sha512').update(ed.etc.concatBytes(...m)).digest();

const HRP = 'wot';

function convertBits(data: Uint8Array, from: number, to: number, pad: boolean): number[] {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const maxv = (1 << to) - 1;
  for (const value of data) {
    if (value < 0 || value >> from !== 0) throw new Error('convertBits: bad byte');
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv) !== 0) {
    throw new Error('convertBits: non-zero padding');
  }
  return out;
}

export interface KeyPair {
  secretKey: Uint8Array; // 32 bytes (seed)
  publicKey: Uint8Array; // 32 bytes
  keyId: string; // wot1...
}

export function generateKey(secret?: Uint8Array): KeyPair {
  const secretKey = secret ?? ed.utils.randomPrivateKey();
  if (secretKey.length !== 32) throw new Error('secret key must be 32 bytes');
  const publicKey = ed.getPublicKey(secretKey);
  return { secretKey, publicKey, keyId: keyIdFromPublicKey(publicKey) };
}

export function keyIdFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) throw new Error('public key must be 32 bytes');
  return bech32.encode(HRP, convertBits(publicKey, 8, 5, true), 250);
}

export function publicKeyFromKeyId(keyId: string): Uint8Array | null {
  // Strictly lowercase: bech32's uppercase form would create two
  // spellings of one key — an identity-splitting vector for entry keys.
  if (keyId !== keyId.toLowerCase()) return null;
  try {
    const decoded = bech32.decodeUnsafe(keyId, 250);
    if (!decoded || decoded.prefix !== HRP) return null;
    const bytes = Uint8Array.from(bech32.fromWords(decoded.words));
    return bytes.length === 32 ? bytes : null;
  } catch {
    return null;
  }
}

export function isKeyId(s: string): boolean {
  return publicKeyFromKeyId(s) !== null;
}

export function signBytes(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return ed.sign(message, secretKey);
}

export function verifySignature(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  try {
    return ed.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
