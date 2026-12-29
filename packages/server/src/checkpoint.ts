import { z } from 'zod';
import {
  canonicalBytes,
  canonicalize,
  jwsSign,
  jwsVerify,
  strictParse,
  VerifyError,
  type KeyPair,
} from '@wotcher/protocol';

/**
 * Checkpoint (05): the service key signs (root, size, time) over the
 * journal. Clients collect these during ordinary sync; retro-edits change
 * the root, so any client holding an old checkpoint catches tampering —
 * CT's trick, per-site. Signed with the same detached-JWS envelope as
 * client artifacts so one verifier codebase covers both (07).
 */
const checkpointShape = {
  v: z.literal(1),
  typ: z.literal('checkpoint'),
  iss: z.string().min(8), // service key id
  size: z.number().int().nonnegative(),
  root: z.string().regex(/^[0-9a-f]{64}$/),
  time: z.number().int().nonnegative(),
};

const checkpointSchema = z
  .object({ ...checkpointShape, sig: z.string().min(20) })
  .strict();
const checkpointNoSigSchema = z.object(checkpointShape).strict();

export type Checkpoint = z.infer<typeof checkpointNoSigSchema>;

export function signCheckpoint(cp: Checkpoint, serviceKey: KeyPair): string {
  const def = checkpointNoSigSchema.parse(cp);
  const payload = canonicalBytes(def);
  const sig = jwsSign(payload, serviceKey.keyId, serviceKey.secretKey);
  return canonicalize({ ...def, sig }) as string;
}

/** Throws VerifyError on any problem; returns the verified checkpoint. */
export function verifyCheckpoint(raw: string, expectedIss?: string): Checkpoint {
  let parsed: unknown;
  try {
    parsed = strictParse(raw);
  } catch (e) {
    throw new VerifyError('parse', (e as Error).message);
  }
  const obj = parsed as Record<string, unknown>;
  const sig = obj['sig'];
  if (typeof sig !== 'string') throw new VerifyError('schema', 'checkpoint missing sig');
  checkpointSchema.parse(obj); // whole envelope strict: no extra fields anywhere
  const { sig: _sig, ...rest } = obj;
  const def = checkpointNoSigSchema.safeParse(rest);
  if (!def.success) throw new VerifyError('schema', JSON.stringify(def.error.issues));
  jwsVerify(sig, canonicalBytes(rest));
  if (expectedIss && def.data.iss !== expectedIss) {
    throw new VerifyError('jws', `checkpoint iss ${def.data.iss} != expected ${expectedIss}`);
  }
  return def.data;
}
