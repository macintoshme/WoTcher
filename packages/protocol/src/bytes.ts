/** Byte utilities: UTF-8 and strict base64url (JWS flavor, no padding). */

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export function utf8(s: string): Uint8Array {
  return encoder.encode(s);
}

export function fromUtf8(b: Uint8Array): string {
  return decoder.decode(b);
}

export function utf8ByteLength(s: string): number {
  return encoder.encode(s).length;
}

const B64U_RE = /^[A-Za-z0-9_-]+$/;

/** base64url without padding, as required by JWS (RFC 7515). */
export function b64uEncode(b: Uint8Array): string {
  return Buffer.from(b).toString('base64url');
}

/** Strict decode: canonical charset, no padding, round-trips exactly. */
export function b64uDecode(s: string): Uint8Array {
  if (s.length === 0 || !B64U_RE.test(s)) {
    throw new Error(`not canonical base64url: ${JSON.stringify(s.slice(0, 24))}`);
  }
  const bytes = Buffer.from(s, 'base64url');
  if (b64uEncode(bytes) !== s) {
    throw new Error('non-canonical base64url (non-zero trailing bits)');
  }
  return new Uint8Array(bytes);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function hexToBytes(hex: string): Uint8Array {
  if (!/^([0-9a-fA-F]{2})*$/.test(hex)) throw new Error('bad hex');
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

export function bytesToHex(b: Uint8Array): string {
  return Buffer.from(b).toString('hex');
}
