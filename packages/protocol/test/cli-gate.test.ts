import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { runVectors } from '../src/vectors.js';
import { verifyArtifact } from '../src/verify.js';
import { strictParse } from '../src/strict-json.js';

/**
 * Phase 0 gate: the committed test vectors must all pass through the
 * library, and the CLI's independent sign/verify paths must agree with
 * the library on a round trip.
 */
const PKG_DIR = fileURLToPath(new URL('..', import.meta.url));
const VEC_DIR = join(PKG_DIR, 'test-vectors');
const CLI = join(PKG_DIR, 'src', 'cli.ts');

function wotproto(args: string[]): { status: number; stdout: string } {
  try {
    const stdout = execFileSync('npx', ['tsx', CLI, ...args], {
      cwd: PKG_DIR,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout };
  } catch (e) {
    const err = e as { status?: number; stdout?: string };
    return { status: err.status ?? 1, stdout: err.stdout ?? '' };
  }
}

describe('test-vector conformance suite (gate)', () => {
  it('every committed vector passes', () => {
    const results = runVectors(VEC_DIR);
    expect(results.length).toBeGreaterThanOrEqual(30);
    const failed = results.filter((r) => !r.ok);
    expect(failed.map((f) => `${f.file}: ${f.detail}`)).toEqual([]);
  });
});

describe('CLI gate: sign and verify are independent and agree', () => {
  it('keygen → sign → verify round-trips through the CLI', () => {
    const dir = mkdtempSync(join(tmpdir(), 'wotproto-'));
    const defPath = join(dir, 'snapshot.json');
    writeFileSync(
      defPath,
      JSON.stringify({
        v: 1,
        type: 'snapshot',
        site: 'https://wot.example.net',
        base_slot: 0,
        published_at: 1_735_372_800,
        entries: { 'bob@example.com': { level: 'trusted' } },
      })
    );

    const kg = wotproto(['keygen', '--seed', 'cli-gate']);
    expect(kg.status).toBe(0);
    const { keyId, secretKey } = strictParse(kg.stdout) as { keyId: string; secretKey: string };

    const sign = wotproto(['sign', defPath, '--key', secretKey, '-o', join(dir, 'signed.json')]);
    expect(sign.status).toBe(0);

    const verify = wotproto(['verify', join(dir, 'signed.json'), '--origin', 'https://wot.example.net', '--now', '1735372800']);
    expect(verify.status).toBe(0);
    const report = strictParse(verify.stdout) as { ok: boolean; kid: string };
    expect(report.ok).toBe(true);
    expect(report.kid).toBe(keyId);

    // the library path agrees with the CLI on the exact same bytes
    const signedBytes = readFileSync(join(dir, 'signed.json'), 'utf8');
    const { artifact, signer } = verifyArtifact(signedBytes, {
      now: 1_735_372_800,
      origin: 'https://wot.example.net',
    });
    expect(signer.kid).toBe(keyId);
    expect(artifact.type).toBe('snapshot');
  }, 60_000);

  it('CLI verify-vectors exits 0 on the committed suite', () => {
    const run = wotproto(['verify-vectors', VEC_DIR]);
    expect(run.status).toBe(0);
    expect(run.stdout).toMatch(/vectors pass/);
  }, 60_000);
});
