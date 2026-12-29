import { canonicalBytes, jwsVerify, type JwsSignerInfo } from './jws.js';
import { strictParse } from './strict-json.js';
import {
  artifactNoSigSchema,
  LIMITS,
  summarizeZod,
  type Artifact,
  type GovernanceAction,
  type Invite,
  type Message,
  type Snapshot,
} from './schema.js';
import { VerifyError } from './errors.js';

/**
 * The verification path (07: validate at ingestion; 03's mailbox rule means
 * callers re-run this at evaluation time — never trust stored bytes).
 *
 * Order matters: parse → strip sig → schema (strict) → time window →
 * origin → canonical bytes → JWS seal. Cheapest rejects first; the seal
 * check is the last so structured rejects come from the earlier stages.
 */
export interface VerifyContext {
  /** seconds; the injected clock keeps verification deterministic */
  now: number;
  /** if given, the artifact's `site` must equal it exactly (05 origin-binding) */
  origin?: string;
  /**
   * Accepted `published_at` window around `now` (05 rule 5). Defaults are
   * the ingestion window; boot/audit re-verification of STORED history
   * passes a huge `past` (old artifacts are valid, just old).
   */
  window?: { past: number; future: number };
}

export interface Verified<A extends Artifact = Artifact> {
  artifact: A;
  signer: JwsSignerInfo;
  /** the detached JWS as transmitted — needed to re-store canonical bytes */
  sig: string;
}

/** Accepted `published_at` window (05 rule 5). */
export const TIME_PAST_SECONDS = 86_400;
export const TIME_FUTURE_SECONDS = 300;

export function verifyArtifact<A extends Artifact = Artifact>(
  raw: string,
  ctx: VerifyContext,
  narrow?: (a: Artifact) => a is A
): Verified<A> {
  if (Buffer.byteLength(raw, 'utf8') > LIMITS.artifactBytes) {
    throw new VerifyError('limits', `artifact exceeds ${LIMITS.artifactBytes} bytes`);
  }

  let parsed: unknown;
  try {
    parsed = strictParse(raw, LIMITS.artifactBytes);
  } catch (e) {
    throw new VerifyError('parse', (e as Error).message);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new VerifyError('parse', 'artifact must be a JSON object');
  }

  const obj = parsed as Record<string, unknown>;
  const sig = obj['sig'];
  if (typeof sig !== 'string') {
    throw new VerifyError('schema', 'missing string field "sig"');
  }
  const withoutSig = { ...obj };
  delete withoutSig.sig;

  const result = artifactNoSigSchema.safeParse(withoutSig);
  if (!result.success) {
    throw new VerifyError('schema', summarizeZod(result.error));
  }
  const artifact = result.data as Artifact;

  // Cross-field pairing the shape layer cannot express (see governanceSchema):
  // pause/seasoning state an end, clear must not (D018: a pause without an
  // expiry does not exist in this system).
  if (
    isGovernance(artifact) &&
    (artifact.op === 'clear' ? artifact.until !== undefined : artifact.until === undefined)
  ) {
    throw new VerifyError(
      'schema',
      artifact.op === 'clear' ? "governance 'clear' must omit until" : `governance '${artifact.op}' requires until`
    );
  }

  const past = ctx.window?.past ?? TIME_PAST_SECONDS;
  const future = ctx.window?.future ?? TIME_FUTURE_SECONDS;
  if (artifact.published_at < ctx.now - past || artifact.published_at > ctx.now + future) {
    throw new VerifyError(
      'time-window',
      `published_at ${artifact.published_at} outside [now-${past}, now+${future}] (now=${ctx.now})`
    );
  }
  if (ctx.origin !== undefined && artifact.site !== ctx.origin) {
    throw new VerifyError('origin-mismatch', `site ${artifact.site} != expected ${ctx.origin}`);
  }

  // Signature commits to canonical bytes of the artifact minus sig (05 rule 6).
  const signer = jwsVerify(sig, canonicalBytes(withoutSig));

  if (narrow && !narrow(artifact)) {
    throw new VerifyError('schema', 'artifact is not the expected type');
  }
  return { artifact: artifact as A, signer, sig };
}

export const isSnapshot = (a: Artifact): a is Snapshot => a.type === 'snapshot';
export const isMessage = (a: Artifact): a is Message => a.type === 'message';
export const isInvite = (a: Artifact): a is Invite => a.type === 'message' && a.kind === 'invite';
export const isGovernance = (a: Artifact): a is GovernanceAction =>
  a.type === 'message' && a.kind === 'governance';

export function verifySnapshot(raw: string, ctx: VerifyContext): Verified<Snapshot> {
  return verifyArtifact<Snapshot>(raw, ctx, isSnapshot);
}

export function verifyMessage(raw: string, ctx: VerifyContext): Verified<Message> {
  return verifyArtifact<Message>(raw, ctx, isMessage);
}
