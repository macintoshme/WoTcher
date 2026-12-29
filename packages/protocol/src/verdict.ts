import { z } from 'zod';
import { canonicalBytes, jwsSign, jwsVerify } from './jws.js';
import { canonicalize } from './canonical.js';
import { strictParse } from './strict-json.js';
import { VerifyError } from './errors.js';
import { isKeyId } from './keys.js';
import { originUrlSchema, subjectKeySchema, uintSafeSchema } from './schema.js';
import type { KeyPair } from './keys.js';
import type { TrustClass } from './evaluate.js';

/**
 * Verdict (05): the only outward-facing fact the system produces (07).
 * Service-key signed, answers the middleware. `exp <= iat + 120` is a
 * protocol cap (08 T10), not a config knob — a verifier must refuse a
 * longer verdict no matter who signed it.
 *
 * Same detached-JWS envelope as client artifacts and checkpoints, so one
 * verifier codebase covers everything (07).
 */
export const VERDICT_MAX_TTL = 120;

const verdictShape = {
  v: z.literal(1),
  typ: z.literal('verdict'),
  iss: z.string().refine(isKeyId, { message: 'verdict iss must be a wot1 key id' }),
  aud: originUrlSchema, // the site origin the middleware serves
  sub: subjectKeySchema, // handle, or key id while unbound (05)
  allow: z.boolean(),
  level: z.enum(['owner', 'moderator', 'trusted', 'poor-judgement', 'untrusted']).nullable() as z.ZodType<
    TrustClass | null,
    z.ZodTypeDef,
    TrustClass | null
  >,
  policy_epoch: uintSafeSchema,
  iat: uintSafeSchema,
  exp: uintSafeSchema,
};

export const verdictSchema = z.object({ ...verdictShape, sig: z.string().min(20).max(4096) }).strict();
export const verdictNoSigSchema = z.object(verdictShape).strict();
export type Verdict = z.infer<typeof verdictSchema>;
export type VerdictBody = z.infer<typeof verdictNoSigSchema>;

/** Sign (service key); returns canonical text with the detached seal embedded. */
export function signVerdict(body: VerdictBody, key: KeyPair): string {
  const def = verdictNoSigSchema.parse(body);
  if (def.exp - def.iat > VERDICT_MAX_TTL) {
    throw new Error(`verdict TTL ${def.exp - def.iat}s exceeds protocol cap ${VERDICT_MAX_TTL}s (08 T10)`);
  }
  const sig = jwsSign(canonicalBytes(def), key.keyId, key.secretKey);
  return canonicalize({ ...def, sig }) as string;
}

export interface VerdictVerifyContext {
  now: number;
  /** refuse verdicts not issued for this exact site origin */
  aud: string;
  /** refuse verdicts not signed by this key id (the discovery doc's) */
  iss?: string;
  /** clock-skew grace both directions, seconds (default 5) */
  skew?: number;
}

export function verifyVerdict(raw: string, ctx: VerdictVerifyContext): Verdict {
  let parsed: unknown;
  try {
    parsed = strictParse(raw);
  } catch (e) {
    throw new VerifyError('parse', (e as Error).message);
  }
  const obj = parsed as Record<string, unknown> | null;
  if (typeof obj !== 'object' || obj === null) throw new VerifyError('schema', 'verdict must be a JSON object');
  const sig = obj['sig'];
  if (typeof sig !== 'string') throw new VerifyError('schema', 'verdict missing sig');
  const { sig: _sig, ...rest } = obj;
  const def = verdictSchema.safeParse(obj);
  if (!def.success) throw new VerifyError('schema', JSON.stringify(def.error.issues));
  jwsVerify(sig, canonicalBytes(rest)); // self-contained: kid carries the key (05 rule 3)
  const v = def.data;
  if (ctx.iss && v.iss !== ctx.iss) {
    throw new VerifyError('jws', `verdict iss ${v.iss} != expected ${ctx.iss}`);
  }
  if (v.aud !== ctx.aud) throw new VerifyError('origin-mismatch', `verdict aud ${v.aud} != ${ctx.aud}`);
  const skew = ctx.skew ?? 5;
  if (v.exp - v.iat > VERDICT_MAX_TTL) {
    throw new VerifyError('limits', `verdict TTL ${v.exp - v.iat}s exceeds ${VERDICT_MAX_TTL}s (T10)`);
  }
  if (ctx.now > v.exp + skew) throw new VerifyError('time-window', 'verdict expired');
  if (ctx.now + skew < v.iat) throw new VerifyError('time-window', 'verdict issued in the future');
  return v;
}
