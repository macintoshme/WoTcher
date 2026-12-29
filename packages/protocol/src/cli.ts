#!/usr/bin/env node
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { generateKey } from './keys.js';
import { bytesToHex } from './bytes.js';
import { signArtifact } from './build.js';
import { verifyArtifact } from './verify.js';
import { strictParse } from './strict-json.js';
import { VerifyError } from './errors.js';
import { runVectors } from './vectors.js';

/**
 * wotproto — the Phase 0 gate surface. `sign` and `verify` are the two
 * independent implementation paths that must agree on every vector.
 */
const USAGE = `wotproto <command>
  keygen [--seed <utf8>]                     new identity key (TEST key if --seed)
  sign <file> --key <hex-secret> [-o out]    seal an artifact definition (no sig inside)
  verify <file> [--origin <o>] [--now <s>]   verify one artifact (exit 0/1)
  verify-vectors <dir>                       conformance run over test vectors
`;

function main(argv: string[]): number {
  const cmd = argv[0];
  const flags = new Map<string, string | boolean>();
  const positional: string[] = [];
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags.set(key, next);
        i++;
      } else flags.set(key, true);
    } else if (a.startsWith('-o') && a.length === 2) {
      flags.set('o', argv[++i] ?? '');
    } else positional.push(a);
  }

  if (cmd === 'keygen') {
    const seed = flags.get('seed');
    const key =
      typeof seed === 'string'
        ? generateKey(new Uint8Array(createHash('sha256').update(`WOT TEST ONLY ${seed}`).digest()))
        : generateKey();
    if (typeof seed === 'string') console.error('note: deterministic TEST key (public seed) — never for real use');
    console.log(
      JSON.stringify({ keyId: key.keyId, publicKey: bytesToHex(key.publicKey), secretKey: bytesToHex(key.secretKey) }, null, 2)
    );
    return 0;
  }

  if (cmd === 'sign') {
    const file = positional[0];
    const secretHex = flags.get('key');
    if (!file || typeof secretHex !== 'string') {
      console.error(USAGE);
      return 2;
    }
    const secret = Uint8Array.from(Buffer.from(secretHex, 'hex'));
    const key = generateKey(secret);
    const definition = strictParse(readFileSync(file, 'utf8'));
    const signed = signArtifact(definition, key);
    const out = typeof flags.get('o') === 'string' ? (flags.get('o') as string) : `${file}.signed`;
    writeFileSync(out, signed);
    console.error(`signed → ${out} (signer key ${key.keyId})`);
    return 0;
  }

  if (cmd === 'verify') {
    const file = positional[0];
    if (!file) {
      console.error(USAGE);
      return 2;
    }
    const now = typeof flags.get('now') === 'string' ? Number(flags.get('now')) : Math.floor(Date.now() / 1000);
    const origin = typeof flags.get('origin') === 'string' ? (flags.get('origin') as string) : undefined;
    try {
      const { artifact, signer } = verifyArtifact(readFileSync(file, 'utf8'), { now, origin });
      console.log(JSON.stringify({ ok: true, type: artifact.type, kid: signer.kid, site: artifact.site }, null, 2));
      return 0;
    } catch (e) {
      if (e instanceof VerifyError) {
        console.error(JSON.stringify({ ok: false, code: e.code, message: e.message }));
        return 1;
      }
      throw e;
    }
  }

  if (cmd === 'verify-vectors') {
    const dir = positional[0];
    if (!dir) {
      console.error(USAGE);
      return 2;
    }
    const results = runVectors(dir);
    let failed = 0;
    for (const r of results) {
      if (!r.ok) {
        failed++;
        console.log(`FAIL ${r.file}: ${r.detail}`);
      }
    }
    console.log(`${results.length - failed}/${results.length} vectors pass (${dir})`);
    return failed === 0 ? 0 : 1;
  }

  console.error(USAGE);
  return 2;
}

process.exit(main(process.argv.slice(2)));
