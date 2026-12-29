import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { canonicalBytes, isKeyId } from '@wotcher/protocol';

/**
 * Service configuration (07): one YAML file, everything a policy opinion is,
 * a knob. Owner/Moderator are key fingerprints — never emails (AGENTS).
 * Durations are strings ("168h"); seconds are what the code uses.
 */
const duration = z
  .string()
  .regex(/^\d+(\.\d+)?(s|m|h|d)$/, 'duration like 60s / 15m / 168h / 7d')
  .transform((s) => {
    const n = parseFloat(s);
    const unit = { s: 1, m: 60, h: 3600, d: 86400 }[s.slice(-1) as 's' | 'm' | 'h' | 'd'];
    return Math.floor(n * unit);
  });

const keyIdStr = z.string().refine(isKeyId, { message: 'must be a wot1 key id' });
const secretPath = z.string().min(1); // file containing 64-hex (32 bytes), chmod 600

export const configSchema = z
  .object({
    site: z
      .object({
        origin: z.string().refine((s) => /^https:\/\/[a-z0-9.-]+(:\d+)?$/.test(s), {
          message: 'site.origin must be a bare https origin',
        }),
        service_key: secretPath,
      })
      .strict(),
    owner: keyIdStr,
    moderators: z.array(keyIdStr).default([]),
    policy: z
      .object({
        anchors: z.array(keyIdStr).default([]),
        seasoning: z
          .object({
            delay: duration.default('168h'),
            invite_exempt: z.boolean().default(true),
          })
          .strict()
          .default({}),
        burst: z
          .object({
            threshold: z.number().int().positive().default(10),
            window: duration.default('168h'),
            cooldown: z.union([duration, z.literal('match')]).default('match'),
            auto_pause: z.boolean().default(true),
          })
          .strict()
          .default({}),
      })
      .strict()
      .default({}),
    session: z
      .object({
        token_ttl: duration.default('15m'),
        refresh_cap: z.number().int().positive().default(7),
        chain_window: duration.default('24h'),
        /** HMAC secret for middleware→WoTcher session grants (07-A) */
        grant_secret: secretPath,
        grant_ttl: duration.default('60s'),
      })
      .strict(),
    verdict: z
      .object({
        /** 08 T10: verdict lifetimes are protocol-capped at 120s; the
         * operator tunes within that ceiling only */
        ttl: duration.pipe(z.number().int().min(5).max(120)).default('2m'),
      })
      .strict()
      .default({}),
    governance: z
      .object({
        report_rate_limit: duration
          .default('1d')
          .describe('rate-limit window; count cap below'),
        reports_per_window: z.number().int().positive().default(10),
        /** service-token secret for API B (middleware) auth */
        service_token: secretPath,
      })
      .strict(),
    rate_limits: z
      .object({
        ip_requests_per_min: z.number().int().positive().default(120),
        snapshot_writes_per_hour: z.number().int().positive().default(30),
      })
      .strict()
      .default({}),
    storage: z.string().min(1), // data dir; SQLite lives at <storage>/wotcher.sqlite
    witnesses: z.array(z.string()).default([]),
  })
  .strict();

export type Config = z.infer<typeof configSchema>;

/**
 * Policy digest: everything governance-relevant, canonicalized. A change
 * here is a policy epoch bump (05/07) — verdicts carry the epoch and
 * sessions re-validate.
 */
export function policyDigest(cfg: Config): string {
  const material = {
    origin: cfg.site.origin,
    owner: cfg.owner,
    moderators: cfg.moderators,
    anchors: cfg.policy.anchors,
    seasoning: cfg.policy.seasoning,
    burst: cfg.policy.burst,
    verdict_ttl: cfg.verdict.ttl,
  };
  return createHash('sha256').update(canonicalBytes(material)).digest('hex');
}

export function loadConfig(path: string): Config {
  const raw: unknown = parseYaml(readFileSync(path, 'utf8'));
  return configSchema.parse(raw);
}

export function readSecret(path: string): Buffer {
  const hex = readFileSync(path, 'utf8').trim();
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    throw new Error(`secret file ${path}: expected 64 hex chars (32 bytes)`);
  }
  return Buffer.from(hex, 'hex');
}
