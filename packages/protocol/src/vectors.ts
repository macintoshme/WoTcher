import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { VerifyError } from './errors.js';
import { strictParse } from './strict-json.js';
import { verifyArtifact } from './verify.js';
import { deriveAndEvaluate } from './evaluate.js';
import { SlotLedger } from './cas.js';

/**
 * Test-vector conformance runner (Phase 0 gate). Shared by the vitest suite
 * and `wotproto verify-vectors` — vectors are committed JSON fixtures.
 *
 * Kinds:
 *  - artifact: { expect:{valid, code?}, origin?, now, raw } → verify path
 *  - eval:     { now, origin?, config, snapshots:[{handle,raw}],
 *                expect:{ subjects:{ <name>: {class?,access?,vouchCapable?,override?} } } }
 *  - cas:      { ops: [[handle, base, "slot:N"|"stale"|"future"]] }
 */
export interface VectorResult {
  file: string;
  ok: boolean;
  detail?: string;
}

interface ArtifactVector {
  kind: 'artifact';
  expect: { valid: boolean; code?: string };
  origin?: string;
  now: number;
  raw: string;
}

interface EvalVector {
  kind: 'eval';
  now: number;
  origin?: string;
  config: {
    owner: string;
    moderators: string[];
    anchors?: string[];
    spreadGate?: string[];
    spreadGatePairs?: [string, string][];
    revoked?: string[];
  };
  snapshots: { handle: string; raw: string }[];
  expect: {
    subjects: Record<
      string,
      { class?: string | null; access?: boolean; vouchCapable?: boolean; override?: string }
    >;
  };
}

interface CasVector {
  kind: 'cas';
  ops: [string, number, string][];
}

type Vector = { description: string } & (ArtifactVector | EvalVector | CasVector);

function runArtifact(v: ArtifactVector): string | null {
  const ctx = { now: v.now, origin: v.origin };
  try {
    verifyArtifact(v.raw, ctx);
    return v.expect.valid ? null : 'expected invalid artifact, verification passed';
  } catch (e) {
    if (v.expect.valid) return `expected valid artifact: ${(e as Error).message}`;
    if (e instanceof VerifyError && v.expect.code && e.code !== v.expect.code) {
      return `expected reject code "${v.expect.code}", got "${e.code}" (${e.message})`;
    }
    if (!(e instanceof VerifyError)) return `unexpected error: ${(e as Error).stack}`;
    return null;
  }
}

function runEval(v: EvalVector): string | null {
  const result = deriveAndEvaluate(
    v.snapshots,
    {
      ownerKeyId: v.config.owner,
      moderatorKeyIds: v.config.moderators,
      anchorKeyIds: v.config.anchors,
      spreadGatedHandles: v.config.spreadGate,
      spreadGatedPairs: v.config.spreadGatePairs?.map(([issuer, subject]) => ({ issuer, subject })),
      revokedKeyIds: v.config.revoked,
    },
    { now: v.now, origin: v.origin }
  );
  const problems: string[] = [];
  for (const [name, want] of Object.entries(v.expect.subjects)) {
    const got = result.subjects[name];
    if (!got) {
      problems.push(`subject ${name} missing`);
      continue;
    }
    if (want.class !== undefined && got.class !== want.class) problems.push(`${name}: class ${got.class} != ${want.class}`);
    if (want.access !== undefined && got.access !== want.access) problems.push(`${name}: access ${got.access} != ${want.access}`);
    if (want.vouchCapable !== undefined && got.vouchCapable !== want.vouchCapable)
      problems.push(`${name}: vouchCapable ${got.vouchCapable} != ${want.vouchCapable}`);
    if (want.override !== undefined && got.override !== want.override)
      problems.push(`${name}: override ${got.override} != ${want.override}`);
  }
  return problems.length ? problems.join('; ') : null;
}

function runCas(v: CasVector): string | null {
  const ledger = new SlotLedger();
  for (const [handle, base, expect] of v.ops) {
    const r = ledger.apply(handle, base);
    const got = r.ok ? `slot:${r.slot}` : r.reason;
    if (got !== expect) return `apply(${handle}, base=${base}) → ${got}, expected ${expect}`;
  }
  return null;
}

export function runVectorFile(path: string): VectorResult {
  const file = path.split('/').pop() ?? path;
  const v = strictParse(readFileSync(path, 'utf8'), 8_388_608) as unknown as Vector;
  try {
    let detail: string | null = null;
    if (v.kind === 'artifact') detail = runArtifact(v);
    else if (v.kind === 'eval') detail = runEval(v);
    else if (v.kind === 'cas') detail = runCas(v);
    else detail = `unknown vector kind: ${JSON.stringify((v as { kind?: string }).kind)}`;
    return { file, ok: detail === null, detail: detail ?? undefined };
  } catch (e) {
    return { file, ok: false, detail: `runner crashed: ${(e as Error).stack ?? e}` };
  }
}

export function runVectors(dir: string): VectorResult[] {
  return readdirSync(dir)
    .filter((f) => f.endsWith('.json'))
    .sort()
    .map((f) => runVectorFile(join(dir, f)));
}
