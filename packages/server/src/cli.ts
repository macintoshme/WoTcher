#!/usr/bin/env node
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { serve } from '@hono/node-server';
import { generateKey, normalizeHandle, signArtifact } from '@wotcher/protocol';
import { createService } from './service.js';
import { loadConfig, policyDigest, readSecret } from './config.js';
import { loadOrCreateKey } from './keystore.js';
import { encodeGrant, mintGrant } from './sessions.js';
import { deriveState } from './state.js';
import { audit, getMeta, handleHash } from './db.js';
import { journalRows } from './journal.js';

/**
 * wotcher CLI (07-C, admin/local-first): keygen, init, serve, audit,
 * export, grant, invite. Admin power lives here via filesystem custody of
 * the config + secrets — deliberately no HTTP admin surface in v1.
 */

const USAGE = `wotcher <command> --config <file>
  keygen [--out <file>]                       new Ed25519 key (service/owner)
  init        --config <file>                 create the database, apply policy epoch
  serve       --config <file> [--port 3000] [--host 127.0.0.1] [--skip-audit]
  audit       --config <file>                 re-verify journal + checkpoints (exit 1 on problems)
  export      --config <file> --out <dir>     journal + checkpoints as NDJSON (backups/witnesses)
  grant       --config <file> --handle <email> [--invite-exempt] [--ttl 60]
  invite      --config <file> --owner-key <file> --handle <email>
                  [--op create|revoke] [--ttl 7d] [--code <hex32>]
                                              sign an Owner invite (stdout canonical JSON)
  governance  <pause|clear|seasoning> --config <file> --key <file> --sub <handle>
                  [--until +7d|0]             sign a governance act (stdout canonical JSON;
                                              publish via POST /api/v1/governance/actions).
                                              pause/seasoning REQUIRE --until; clear forbids it.
                                              seasoning --until 0 exempts the account now (D018)
  feed        --config <file>                 governance transcript: acts, votes, overrides (JSON)
  flags       --config <file>                 burst heuristic state: dormant? flagged sponsors (JSON)
  ancestry    --config <file> --sub <handle>  who sponsors a subject, sole-tree below it (JSON)
  map         --config <file>                 site-wide trust map, rendered view (JSON; audited, D019)
`;

function parseArgs(argv: string[]): { cmd?: string; positional: string[]; flags: Map<string, string> } {
  const flags = new Map<string, string>();
  const positional: string[] = [];
  const cmd = argv[0];
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) flags.set(a.slice(2), argv[++i] ?? '');
    else positional.push(a);
  }
  return { cmd, positional, flags };
}

function main(argv: string[]): number | null {
  const { cmd, positional, flags } = parseArgs(argv);
  const need = (name: string): string => {
    const v = flags.get(name);
    if (!v) {
      console.error(`missing --${name}\n\n${USAGE}`);
      process.exit(2);
    }
    return v;
  };

  switch (cmd) {
    case 'keygen': {
      const key = generateKey();
      const hex = Buffer.from(key.secretKey).toString('hex');
      const out = flags.get('out');
      if (out) {
        writeFileSync(out, hex + '\n', { mode: 0o600 });
        console.error(`key written to ${out} — key id ${key.keyId}`);
      } else {
        console.log(JSON.stringify({ keyId: key.keyId, publicKey: Buffer.from(key.publicKey).toString('hex'), secretKeyHex: hex }, null, 2));
      }
      return 0;
    }

    case 'init': {
      const svc = createService(need('config'));
      console.error(`db ready at ${svc.cfg.storage} (journal size ${svc.journal.size}, policy epoch ${svc.policyEpoch})`);
      svc.close();
      return 0;
    }

    case 'serve': {
      const svc = createService(need('config'));
      if (!flags.get('skip-audit')) {
        const report = svc.auditBoot();
        if (report.rootMismatchAt !== null) {
          console.error(`!! ALARM: checkpoint root mismatch at journal size ${report.rootMismatchAt} — this database was edited behind our back`);
        }
        if (report.invalid.length > 0) {
          console.error(`!! ALARM: ${report.invalid.length} stored artifact(s) fail verification (inert, listed below):`);
          for (const bad of report.invalid.slice(0, 20)) console.error(`   seq ${bad.seq}: ${bad.reason}`);
        }
        console.error(`boot audit: ${report.rows} rows, ${report.invalid.length} invalid, root ${report.rootMismatchAt === null ? 'ok' : 'MISMATCH'}`);
      }
      const port = Number(flags.get('port') ?? '3000');
      const host = flags.get('host') ?? '127.0.0.1';
      serve({ fetch: svc.app.fetch, port, hostname: host });
      console.error(`wotcher serving ${svc.cfg.site.origin} on http://${host}:${port} (origin must match; policy epoch ${svc.policyEpoch})`);
      return null; // serve keeps the loop alive; never process.exit or we suicide the listener
    }

    case 'audit': {
      const svc = createService(need('config'), { log: () => {} });
      const report = svc.auditBoot();
      const out = {
        rows: report.rows,
        invalid: report.invalid,
        rootMismatchAt: report.rootMismatchAt,
        policyEpoch: getMeta(svc.db, 'policy_epoch'),
        policyDigest: policyDigest(svc.cfg),
      };
      console.log(JSON.stringify(out, null, 2));
      const ok = report.invalid.length === 0 && report.rootMismatchAt === null;
      svc.close();
      return ok ? 0 : 1;
    }

    case 'export': {
      const svc = createService(need('config'), { log: () => {} });
      const dir = need('out');
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, 'journal.ndjson'), journalRows(svc.db).map((r) => JSON.stringify(r)).join('\n') + '\n');
      writeFileSync(
        join(dir, 'checkpoints.ndjson'),
        (svc.db.prepare('SELECT artifact FROM checkpoints ORDER BY size').all() as unknown as { artifact: string }[])
          .map((r) => r.artifact + '\n')
          .join('')
      );
      // the audit trail too: an export should be able to replay the WHOLE
      // governance record (accepts, renders, acts) by an outside witness
      writeFileSync(
        join(dir, 'audit.ndjson'),
        (svc.db.prepare('SELECT at, actor, action, detail FROM audit ORDER BY seq').all() as unknown as object[])
          .map((r) => JSON.stringify(r) + '\n')
          .join('')
      );
      writeFileSync(
        join(dir, 'meta.json'),
        JSON.stringify({ origin: svc.cfg.site.origin, service_key_id: svc.serviceKey.keyId, size: svc.journal.size }, null, 2)
      );
      console.error(`exported ${svc.journal.size} journal rows → ${dir}`);
      svc.close();
      return 0;
    }

    case 'grant': {
      const cfg = loadConfig(need('config'));
      const secret = readSecret(cfg.session.grant_secret);
      const ttl = Number(flags.get('ttl') ?? String(cfg.session.grant_ttl));
      const payload = mintGrant({
        handle: need('handle'),
        origin: cfg.site.origin,
        now: Math.floor(Date.now() / 1000),
        ttlSeconds: ttl,
        inviteExempt: flags.has('invite-exempt'),
      });
      console.log(encodeGrant(payload, secret));
      return 0;
    }

    case 'invite': {
      const cfg = loadConfig(need('config'));
      const ownerKey = loadOrCreateKey(need('owner-key'));
      if (ownerKey.keyId !== cfg.owner) {
        console.error(
          `owner-key file is ${ownerKey.keyId} but config owner is ${cfg.owner} — refusing (D021 invites are Owner-signed)`
        );
        return 2;
      }
      const handle = normalizeHandle(need('handle'));
      if (!handle) {
        console.error('handle does not normalize');
        return 2;
      }
      const op = (flags.get('op') ?? 'create') as 'create' | 'revoke';
      if (op !== 'create' && op !== 'revoke') {
        console.error('--op must be create or revoke');
        return 2;
      }
      const code = flags.get('code') ?? randomBytes(16).toString('hex');
      if (!/^[0-9a-f]{32}$/.test(code)) {
        console.error('--code must be 32 hex chars (16 bytes)');
        return 2;
      }
      const now = Math.floor(Date.now() / 1000);
      const ttlSec = parseDuration(flags.get('ttl') ?? '7d');
      // a create's exp is the redemption deadline; a revoke is immediate
      const exp = op === 'create' ? now + ttlSec : now;
      const artifact = signArtifact(
        {
          v: 1,
          type: 'message',
          kind: 'invite',
          site: cfg.site.origin,
          published_at: now,
          op,
          sub: handle,
          code,
          exp,
        },
        ownerKey
      );
      console.log(artifact);
      console.error(`# ${op} invite for ${handle} — code: ${code} (hand to the invitee for their login)`);
      return 0;
    }

    case 'governance': {
      const cfg = loadConfig(need('config'));
      const op = (positional[0] ?? '') as 'pause' | 'clear' | 'seasoning';
      if (op !== 'pause' && op !== 'clear' && op !== 'seasoning') {
        console.error(`unknown governance op: "${op}" (pause|clear|seasoning)\n\n${USAGE}`);
        return 2;
      }
      const govKey = loadOrCreateKey(need('key'));
      if (govKey.keyId !== cfg.owner && !cfg.moderators.includes(govKey.keyId)) {
        console.error(`key ${govKey.keyId} is neither the Owner nor a configured Moderator — refusing (07)`);
        return 2;
      }
      const rawSub = need('sub');
      const sub = rawSub.startsWith('wot1') ? rawSub : normalizeHandle(rawSub);
      if (!sub) {
        console.error('--sub does not normalize to a handle or wot1 key id');
        return 2;
      }
      const now = Math.floor(Date.now() / 1000);
      const untilFlag = flags.get('until');
      let until: number | undefined;
      if (op === 'clear') {
        if (untilFlag !== undefined) {
          console.error("clear retires a pause outright — --until is only for pause/seasoning");
          return 2;
        }
      } else {
        if (!untilFlag) {
          console.error(`${op} requires --until (a pause without an end does not exist, D018)`);
          return 2;
        }
        until = untilFlag.startsWith('+')
          ? now + parseDuration(untilFlag.slice(1))
          : Number(untilFlag);
        if (!Number.isInteger(until) || until < 0) {
          console.error('--until must be 0, an epoch, or +<duration> like +7d');
          return 2;
        }
      }
      const artifact = signArtifact(
        {
          v: 1,
          type: 'message',
          kind: 'governance',
          site: cfg.site.origin,
          published_at: now,
          op,
          sub,
          ...(until === undefined ? {} : { until }),
        },
        govKey
      );
      console.log(artifact);
      console.error(
        `# ${op} for ${sub}${until === undefined ? '' : ` until ${until}`} — publish with:\n` +
          `#   curl -s -X POST ${cfg.site.origin}/api/v1/governance/actions \\\n` +
          `#     -H "authorization: Bearer <service-token-hex>" -H 'content-type: application/json' --data-binary @-`
      );
      return 0;
    }

    case 'feed':
    case 'flags':
    case 'ancestry':
    case 'map': {
      const svc = createService(need('config'), { log: () => {} });
      const st = deriveState(svc.db, svc.cfg, Math.floor(Date.now() / 1000));
      let out: unknown;
      if (cmd === 'feed') out = st.feedView();
      else if (cmd === 'flags') out = st.flagsView();
      else if (cmd === 'map') out = st.trustMapView();
      else out = st.ancestryView(need('sub'));
      // D019: every render of a graph view is audit-logged, local CLI included
      audit(svc.db, 'admin', 'governance.render', {
        view: cmd,
        ...(cmd === 'ancestry' ? { hh: handleHash(svc.db, st.resolveEntity(flags.get('sub')!)) } : {}),
      });
      console.log(JSON.stringify(out, null, 2));
      svc.close();
      return 0;
    }

    default:
      console.error(USAGE);
      return 2;
  }
}

/** Same grammar as config durations; returns whole seconds. */
function parseDuration(s: string): number {
  const m = /^(\d+(\.\d+)?)(s|m|h|d)$/.exec(s);
  if (!m) throw new Error(`bad duration: ${s} (use 60s/15m/168h/7d)`);
  const unit = { s: 1, m: 60, h: 3600, d: 86400 }[m[3] as 's' | 'm' | 'h' | 'd'];
  return Math.floor(parseFloat(m[1]) * unit);
}

const exitCode = main(process.argv.slice(2));
if (exitCode !== null) process.exit(exitCode);
