import { z } from 'zod';
import { utf8ByteLength } from './bytes.js';
import { isKeyId } from './keys.js';
import { isNormalizedHandle } from './normalize.js';

/**
 * Wire schemas (05). Every schema is STRICT: unknown fields are errors
 * (05 rule 4, forgery-via-parser-confusion defense). Size caps are
 * protocol defaults; services may only tighten them (07).
 */
export const LIMITS = {
  artifactBytes: 262_144,
  entries: 1024,
  evidenceItems: 16,
  linkItems: 8,
  reportReasonBytes: 4096,
  revocationReasonBytes: 1024,
  noteBytes: 1024,
  sigStringChars: 4096,
} as const;

const uintSafe = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);

const subjectKey = z.string().refine(
  (k) => isNormalizedHandle(k) || isKeyId(k),
  { message: 'subject key must be a normalized handle or a valid wot1 key id' }
);

const originUrl = z.string().refine((s) => {
  try {
    const u = new URL(s);
    return (
      u.protocol === 'https:' &&
      (u.pathname === '' || u.pathname === '/') &&
      !u.username &&
      !u.password &&
      !u.search &&
      !u.hash
    );
  } catch {
    return false;
  }
}, { message: 'site must be a bare https origin' });

const sigString = z.string().min(20).max(LIMITS.sigStringChars);
const byteBounded = (max: number, msg: string) =>
  (s: z.ZodString) => s.refine((v) => utf8ByteLength(v) <= max, { message: msg });

const entryShape = z
  .object({
    level: z.enum(['untrusted', 'poor-judgement', 'trusted']),
    since: uintSafe.optional(),
  })
  .strict();

/* ------------------------------- snapshot ------------------------------ */

const snapshotShape = {
  v: z.literal(1),
  type: z.literal('snapshot'),
  site: originUrl,
  base_slot: uintSafe,
  published_at: uintSafe,
  entries: z
    .record(subjectKey, entryShape)
    .refine((m) => Object.keys(m).length <= LIMITS.entries, {
      message: `entries exceeds cap (${LIMITS.entries})`,
    }),
};

export const snapshotSchema = z.object({ ...snapshotShape, sig: sigString }).strict();
export const snapshotNoSigSchema = z.object(snapshotShape).strict();
export type Snapshot = z.infer<typeof snapshotSchema>;

/* -------------------------------- message ------------------------------ */

const sha256Hex = z.string().regex(/^[0-9a-f]{64}$/, 'evidence item must be a sha256 hex digest');
const linkUrl = z.string().refine(
  (s) => {
    try {
      const u = new URL(s);
      return u.protocol === 'https:' || u.protocol === 'http:';
    } catch {
      return false;
    }
  },
  { message: 'link must be an http(s) URL (server never fetches it, 04)' }
);

const reportShape = {
  v: z.literal(1),
  type: z.literal('message'),
  kind: z.literal('report'),
  site: originUrl,
  published_at: uintSafe,
  sub: subjectKey,
  reason: byteBounded(LIMITS.reportReasonBytes, 'report reason exceeds 4 KiB')(z.string().min(1)),
  evidence: z.array(sha256Hex).max(LIMITS.evidenceItems).optional(),
  links: z.array(linkUrl).max(LIMITS.linkItems).optional(),
};

const revocationShape = {
  v: z.literal(1),
  type: z.literal('message'),
  kind: z.literal('revocation'),
  site: originUrl,
  published_at: uintSafe,
  target: z.string().refine(isKeyId, { message: 'revocation target must be a wot1 key id' }),
  reason: byteBounded(LIMITS.revocationReasonBytes, 'revocation reason too large')(z.string().min(1)),
  note: byteBounded(LIMITS.noteBytes, 'note too large')(z.string()).optional(),
};

export const reportSchema = z.object({ ...reportShape, sig: sigString }).strict();
export const revocationSchema = z.object({ ...revocationShape, sig: sigString }).strict();
export const reportNoSigSchema = z.object(reportShape).strict();
export const revocationNoSigSchema = z.object(revocationShape).strict();
export type Report = z.infer<typeof reportSchema>;
export type Revocation = z.infer<typeof revocationSchema>;

export const messageSchema = z.discriminatedUnion('kind', [reportSchema, revocationSchema]);
export const messageNoSigSchema = z.discriminatedUnion('kind', [reportNoSigSchema, revocationNoSigSchema]);
export type Message = Report | Revocation;

// Zod 3 forbids duplicate discriminator values across union options, so the
// artifact layer is a plain union; `type`+`kind` literals still make the
// intended branch unambiguous for well-formed inputs.
export const artifactSchema = z.union([snapshotSchema, messageSchema]);
export const artifactNoSigSchema = z.union([snapshotNoSigSchema, messageNoSigSchema]);
export type Artifact = Snapshot | Message;

export function summarizeZod(err: z.ZodError): string {
  return err.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`).join('; ');
}
