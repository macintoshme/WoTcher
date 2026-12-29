import type { DatabaseSync } from 'node:sqlite';
import { loadConfig, policyDigest, readSecret, type Config } from './config.js';
import { loadOrCreateKey } from './keystore.js';
import { openDb } from './db.js';
import { Journal, auditJournal } from './journal.js';
import { Sessions } from './sessions.js';
import { RateLimiter } from './ratelimit.js';
import { createApp } from './api.js';
import { applyPolicyEpoch } from './state.js';
import { verifyArtifact } from '@wotcher/protocol';

export interface Service {
  cfg: Config;
  db: DatabaseSync;
  journal: Journal;
  sessions: Sessions;
  limiter: RateLimiter;
  serviceKey: ReturnType<typeof loadOrCreateKey>;
  grantSecret: Buffer;
  serviceToken: Buffer;
  policyEpoch: number;
  app: ReturnType<typeof createApp>;
  auditBoot(): { rows: number; invalid: { seq: number; reason: string }[]; rootMismatchAt: number | null };
  close(): void;
}

const HISTORY_WINDOW = { past: 4 * 365 * 86_400, future: 300 };

/** Wire the whole service from a config path (what serve/init/audit all do). */
export function createService(
  configPath: string,
  opts?: { log?: (msg: string) => void; now?: () => number }
): Service {
  const log = opts?.log ?? ((m: string) => console.error(`[wotcher] ${m}`));
  const now = opts?.now ?? (() => Math.floor(Date.now() / 1000));
  const cfg = loadConfig(configPath);
  const serviceKey = loadOrCreateKey(cfg.site.service_key);
  const grantSecret = readSecret(cfg.session.grant_secret);
  const serviceToken = readSecret(cfg.governance.service_token);
  const db = openDb(cfg.storage);
  const policyEpoch = applyPolicyEpoch(db, policyDigest(cfg), log);
  const journal = new Journal(db, serviceKey);
  const limiter = new RateLimiter();
  const sessions = new Sessions(db, cfg, grantSecret, now);
  const app = createApp({ cfg, db, journal, serviceKey, sessions, limiter, serviceToken, now, log });

  const auditBoot: Service['auditBoot'] = () =>
    auditJournal(db, (row) => {
      try {
        const { artifact, signer } = verifyArtifact(row.artifact, {
          now: now(),
          origin: cfg.site.origin,
          window: HISTORY_WINDOW,
        });
        if (signer.kid !== row.signer_key_id) return 'row signer does not match seal';
        if (row.kind === 'snapshot' && artifact.type !== 'snapshot') return 'row kind mismatch';
        if (row.kind === 'message' && artifact.type !== 'message') return 'row kind mismatch';
        return null;
      } catch (e) {
        return (e as Error).message;
      }
    });

  return {
    cfg,
    db,
    journal,
    sessions,
    limiter,
    serviceKey,
    grantSecret,
    serviceToken,
    policyEpoch,
    app,
    auditBoot,
    close: () => db.close(),
  };
}
