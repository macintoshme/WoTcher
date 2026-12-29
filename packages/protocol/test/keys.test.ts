import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { generateKey, isKeyId, keyIdFromPublicKey, publicKeyFromKeyId, signBytes, verifySignature } from '../src/keys.js';
import { b64uDecode, b64uEncode, utf8 } from '../src/bytes.js';

const seed = (s: string) => new Uint8Array(createHash('sha256').update(`WOT TEST ONLY ${s}`).digest());

describe('keys + key ids (wot1 bech32)', () => {
  it('round-trips key id ↔ public key', () => {
    const k = generateKey(seed('roundtrip'));
    expect(k.keyId.startsWith('wot1')).toBe(true);
    expect(publicKeyFromKeyId(k.keyId)).toEqual(k.publicKey);
    expect(keyIdFromPublicKey(k.publicKey)).toBe(k.keyId);
    expect(isKeyId(k.keyId)).toBe(true);
  });

  it('is deterministic from seed', () => {
    expect(generateKey(seed('det')).keyId).toBe(generateKey(seed('det')).keyId);
    expect(generateKey(seed('a')).keyId).not.toBe(generateKey(seed('b')).keyId);
  });

  it('rejects malformed key ids, including uppercase bech32 (identity-split defense)', () => {
    const k = generateKey(seed('rejects'));
    expect(isKeyId(k.keyId.toUpperCase())).toBe(false);
    expect(isKeyId('wot1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq')).toBe(false); // wrong length/checksum
    expect(isKeyId('wtx1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5xqf9')).toBe(false); // wrong hrp
    expect(isKeyId('bob@example.com')).toBe(false);
    expect(isKeyId('wot1')).toBe(false);
  });

  it('signs and verifies; rejects tampering', () => {
    const a = generateKey(seed('signer'));
    const b = generateKey(seed('other'));
    const msg = utf8('canonical bytes under test');
    const sig = signBytes(msg, a.secretKey);
    expect(verifySignature(sig, msg, a.publicKey)).toBe(true);
    expect(verifySignature(sig, msg, b.publicKey)).toBe(false);
    const tampered = new Uint8Array(msg);
    tampered[0] ^= 0x01;
    expect(verifySignature(sig, tampered, a.publicKey)).toBe(false);
    const sig2 = new Uint8Array(sig);
    sig2[10] ^= 0x01;
    expect(verifySignature(sig2, msg, a.publicKey)).toBe(false);
  });
});

describe('strict base64url', () => {
  it('round-trips arbitrary bytes without padding', () => {
    for (const len of [1, 2, 3, 63, 64, 87]) {
      const bytes = new Uint8Array(len, 0).map((_, i) => (i * 37 + len) % 256);
      const enc = b64uEncode(bytes);
      expect(enc).not.toContain('=');
      expect(b64uDecode(enc)).toEqual(bytes);
    }
  });

  it('rejects padding, foreign alphabets, empty input, non-canonical tails', () => {
    expect(() => b64uDecode('AA==')).toThrow(); // padded
    expect(() => b64uDecode('A+/A')).toThrow(); // base64, not base64url
    expect(() => b64uDecode('')).toThrow(); // empty payload never appears in JWS
    expect(() => b64uDecode('_-')).toThrow(); // trailing bits non-zero: re-encode differs
  });
});
