import { existsSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { generateKey, type KeyPair } from '@wotcher/protocol';

/**
 * Service key (03): one Ed25519 key per WoTcher instance; signs checkpoints,
 * verdicts, session artifacts. It lives on disk by design — Tier 0 is out of
 * scope (08); custody is hygiene, not a trust boundary. The point of the
 * gate is that the DB alone never holds this key or anything like it.
 */
export function loadOrCreateKey(path: string): KeyPair {
  if (existsSync(path)) {
    const hex = readFileSync(path, 'utf8').trim();
    if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error(`key file ${path}: expected 64 hex chars`);
    return generateKey(Uint8Array.from(Buffer.from(hex, 'hex')));
  }
  const key = generateKey();
  writeFileSync(path, Buffer.from(key.secretKey).toString('hex') + '\n', { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    /* platform without chmod; acceptable */
  }
  return key;
}

export function newKeyFile(path: string): KeyPair {
  if (existsSync(path)) throw new Error(`refusing to overwrite existing key: ${path}`);
  return loadOrCreateKey(path);
}
