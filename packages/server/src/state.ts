import type { DatabaseSync } from 'node:sqlite';
import {
  evaluateGraph,
  isSnapshot,
  isMessage,
  isGovernance,
  verifyArtifact,
  VerifyError,
  type CurrentSnapshot,
  type EvalResult,
  type GovernanceAction,
  type Report,
  type Revocation,
  type Snapshot,
} from '@wotcher/protocol';
import type { Config } from './config.js';
import { audit, getMeta, handleHash, setMeta } from './db.js';
import { journalRows, type JournalRow } from './journal.js';

/**
 * Canonical trust state, DERIVED from the journal on every read (05), with
 * every stored artifact re-verified first (03's mailbox rule; 07: "storage
 * is reachable outside the API — an unsigned or mis-signed artifact must be
 * inert no matter how it entered the file").
 *
 * Note what is NOT trusted: `handles.current_slot`-style caches don't
 * exist. Slots come from journal rows, so a data-only rollback of a cache
 * column cannot resurrect or orphan a version (05: rollback of the CURRENT
 * pointer is handled by checkpoints + client re-push, not by trusting us).
 */

export interface TamperReport {
  seq: number;
  reason: string;
}

export interface KeyChangeEvent {
  handle: string;
  from: string;
  to: string;
  at: number; // ingested_at of the new pointer's snapshot (05)
}

export interface CurrentVoice {
  handle: string;
  slot: number;
  signerKeyId: string;
  artifact: string; // canonical text, as stored
  snapshot: Snapshot;
  ingestedAt: number;
}

export type VouchSpread =
  | { state: 'active' }
  | { state: 'seasoning'; until: number; reason: 'new-member' }
  | { state: 'paused'; until: number; reason: 'moderation-review' };

/** The latest Owner-invite journal record per invited handle (D021). */
export interface InviteRecord {
  seq: number;
  sub: string;
  code: string;
  op: 'create' | 'revoke';
  exp: number;
  signerKeyId: string;
}

interface HandlePolicy {
  first_seen_at: number;
  invite_exempt: boolean;
  spread_paused_until: number | null;
  spread_pause_reason: string | null;
}

export class DerivedState {
  constructor(
    readonly current: Map<string, CurrentVoice>,
    readonly revokedKeyIds: Set<string>,
    readonly reports: { row: JournalRow; report: Report }[],
    readonly revocations: { row: JournalRow; revocation: Revocation }[],
    readonly keyChanges: KeyChangeEvent[],
    readonly tamper: TamperReport[],
    readonly size: number,
    private readonly policy: Map<string, HandlePolicy>,
    private readonly cfg: Config,
    readonly now: number,
    /** latest invite record per handle, from signature-verified journal rows */
    readonly invites: Map<string, InviteRecord> = new Map(),
    /** codes present in the redemption ledger */
    readonly redeemedCodes: Set<string> = new Set(),
    /** signature-verified governance acts (pause/clear/seasoning), journal order */
    readonly governance: { row: JournalRow; action: GovernanceAction }[] = []
  ) {}

  /** D021: handles whose Owner invite currently roots them as Trusted —
   * an un-redeemed create stands until its TTL; redemption makes it durable
   * (04: the invite IS a root-level endorsement; a keyless invitee must be
   * able to get in, so redemption can never be the gate). */
  invitedHandles(): string[] {
    const out: string[] = [];
    for (const rec of this.invites.values()) {
      if (rec.op !== 'create' || rec.signerKeyId !== this.cfg.owner) continue;
      if (this.redeemedCodes.has(rec.code) || rec.exp > this.now) out.push(rec.sub);
    }
    return out;
  }

  /**
   * Redeem an invite code against a handle at session-mint time.
   * Never rejects the login — an invite is an additive claim, and a stale
   * code riding in a URL must not lock anyone out; misuse is audited.
   */
  redeemInvite(db: DatabaseSync, code: string, handle: string): { applied: boolean; reason?: string } {
    const ignore = (reason: string) => {
      audit(db, 'system', 'invite.redeem_ignored', { reason, hh: handleHash(db, handle) });
      return { applied: false, reason };
    };
    const rec = [...this.invites.values()].find((r) => r.code === code);
    if (!rec) return ignore('no-current-record-for-code'); // superseded or unknown
    if (rec.op !== 'create') return ignore('invite-revoked');
    if (rec.signerKeyId !== this.cfg.owner) return ignore('signer-not-owner');
    if (rec.sub !== handle) return ignore('code-for-other-handle');
    const already = db.prepare('SELECT handle FROM invite_redemptions WHERE code = ?').get(code) as
      | { handle: string }
      | undefined;
    if (already) {
      if (already.handle !== handle) return ignore('code-spent-by-other-handle');
      db.prepare('UPDATE handles SET invite_exempt = 1 WHERE handle = ?').run(handle);
      return { applied: true }; // idempotent: same handle re-login
    }
    if (rec.exp <= this.now) return ignore('invite-expired');
    db.prepare('INSERT OR IGNORE INTO invite_redemptions (code, handle, redeemed_at) VALUES (?,?,?)').run(
      code,
      handle,
      this.now
    );
    db.prepare(
      `INSERT INTO handles (handle, first_seen_at, invite_exempt) VALUES (?,?,1)
       ON CONFLICT(handle) DO UPDATE SET invite_exempt = 1`
    ).run(handle, this.now);
    audit(db, 'system', 'invite.redeem', { hh: handleHash(db, handle), seq: rec.seq });
    return { applied: true };
  }

  vouchSpread(handle: string): VouchSpread {
    const p = this.policy.get(handle);
    if (!p) return { state: 'active' };
    if (p.spread_paused_until !== null && p.spread_paused_until > this.now) {
      return { state: 'paused', until: p.spread_paused_until, reason: 'moderation-review' };
    }
    const delay = this.cfg.policy.seasoning.delay;
    if (delay > 0 && !(this.cfg.policy.seasoning.invite_exempt && p.invite_exempt)) {
      const until = p.first_seen_at + delay;
      if (this.now < until) return { state: 'seasoning', until, reason: 'new-member' };
    }
    return { state: 'active' };
  }

  /** Handles whose vouch spread is currently gated (evaluator's conjunct, D018). */
  gatedHandles(): string[] {
    const out: string[] = [];
    for (const handle of this.policy.keys()) {
      const s = this.vouchSpread(handle);
      if (s.state !== 'active') out.push(handle);
    }
    return out;
  }

  evaluate(): EvalResult {
    const snapshots: CurrentSnapshot[] = [];
    for (const voice of this.current.values()) {
      if (this.revokedKeyIds.has(voice.signerKeyId)) continue;
      snapshots.push({ handle: voice.handle, signerKeyId: voice.signerKeyId, snapshot: voice.snapshot });
    }
    return evaluateGraph(
      { snapshots },
      {
        ownerKeyId: this.cfg.owner,
        moderatorKeyIds: this.cfg.moderators,
        anchorKeyIds: this.cfg.policy.anchors,
        spreadGatedHandles: this.gatedHandles(),
        invitedHandles: this.invitedHandles(),
        revokedKeyIds: [...this.revokedKeyIds],
      }
    );
  }
}

/**
 * Window for stored history: ingestion accepts now-24h…now+5m (05 rule 5),
 * but the journal legitimately holds months-old snapshots — audit/derive
 * accepts any PAST publish (they were window-checked at ingest), still
 * bounded into the future.
 */
const HISTORY_WINDOW = { past: 4 * 365 * 86_400, future: 300 };

export function deriveState(db: DatabaseSync, cfg: Config, now: number): DerivedState {
  const rows = journalRows(db);

  const current = new Map<string, CurrentVoice>();
  const revokedKeyIds = new Set<string>();
  const reports: { row: JournalRow; report: Report }[] = [];
  const revocations: { row: JournalRow; revocation: Revocation }[] = [];
  const invites = new Map<string, InviteRecord>();
  const governance: { row: JournalRow; action: GovernanceAction }[] = [];
  const keyChanges: KeyChangeEvent[] = [];
  const tamper: TamperReport[] = [];

  const ctx = { now, origin: cfg.site.origin, window: HISTORY_WINDOW };
  for (const row of rows) {
    let verified;
    try {
      verified = verifyArtifact(row.artifact, ctx);
    } catch (e) {
      // inert — and LOUD for the audit trail (never counted, never hidden)
      tamper.push({ seq: row.seq, reason: e instanceof VerifyError ? e.message : `verify crashed: ${String(e)}` });
      continue;
    }
    const { artifact, signer } = verified;

    // defense in depth: the row's own metadata must agree with the artifact
    if (signer.kid !== row.signer_key_id) {
      tamper.push({ seq: row.seq, reason: `row signer ${row.signer_key_id} != seal ${signer.kid}` });
      continue;
    }
    if (artifact.site !== cfg.site.origin) {
      tamper.push({ seq: row.seq, reason: 'artifact site does not match this WoTcher' });
      continue;
    }

    if (isSnapshot(artifact)) {
      if (typeof row.handle !== 'string' || row.handle.length === 0) {
        tamper.push({ seq: row.seq, reason: 'snapshot row without handle' });
        continue;
      }
      if (!Number.isInteger(row.slot) || row.slot! < 1) {
        tamper.push({ seq: row.seq, reason: 'snapshot row with bad slot' });
        continue;
      }
      const prev = current.get(row.handle);
      if (prev) {
        if (row.slot === prev.slot) {
          tamper.push({ seq: row.seq, reason: `duplicate slot ${row.slot} for handle` });
          continue;
        }
        if (row.slot! > prev.slot && prev.signerKeyId !== signer.kid) {
          keyChanges.push({ handle: row.handle, from: prev.signerKeyId, to: signer.kid, at: row.ingested_at });
        }
        if (row.slot! <= prev.slot) continue; // older version: history, not voice
      }
      current.set(row.handle, {
        handle: row.handle,
        slot: row.slot!,
        signerKeyId: signer.kid,
        artifact: row.artifact,
        snapshot: artifact,
        ingestedAt: row.ingested_at,
      });
    } else if (isMessage(artifact)) {
      if (artifact.kind === 'revocation') {
        revokedKeyIds.add(artifact.target);
        revocations.push({ row, revocation: artifact });
      } else if (artifact.kind === 'invite') {
        // latest op per invited handle wins (D021); signer is kept so the
        // Owner-only rule survives later config changes
        const prev = invites.get(artifact.sub);
        if (!prev || row.seq > prev.seq) {
          invites.set(artifact.sub, {
            seq: row.seq,
            sub: artifact.sub,
            code: artifact.code,
            op: artifact.op,
            exp: artifact.exp,
            signerKeyId: signer.kid,
          });
        }
      } else if (artifact.kind === 'governance') {
        governance.push({ row, action: artifact });
      } else {
        reports.push({ row, report: artifact });
      }
    }
  }

  const policy = new Map<string, HandlePolicy>();
  const handleRows = db
    .prepare('SELECT handle, first_seen_at, invite_exempt, spread_paused_until, spread_pause_reason FROM handles')
    .all() as unknown as {
    handle: string;
    first_seen_at: number;
    invite_exempt: number;
    spread_paused_until: number | null;
    spread_pause_reason: string | null;
  }[];
  for (const h of handleRows) {
    policy.set(h.handle, {
      first_seen_at: h.first_seen_at,
      invite_exempt: h.invite_exempt === 1,
      spread_paused_until: h.spread_paused_until,
      spread_pause_reason: h.spread_pause_reason,
    });
  }

  // redemption ledger (D021): which invite codes have been spent
  const redeemedCodes = new Set<string>(
    (db.prepare('SELECT code FROM invite_redemptions').all() as unknown as { code: string }[]).map(
      (r) => r.code
    )
  );

  return new DerivedState(
    current,
    revokedKeyIds,
    reports,
    revocations,
    keyChanges,
    tamper,
    rows.length,
    policy,
    cfg,
    now,
    invites,
    redeemedCodes,
    governance
  );
}

/** policy epoch: bumped whenever the policy digest changes (05/07) */
export function applyPolicyEpoch(db: DatabaseSync, digest: string, log: (msg: string) => void): number {
  const prevDigest = getMeta(db, 'policy_digest');
  const prevEpoch = Number(getMeta(db, 'policy_epoch') ?? '0');
  if (prevDigest === digest) return prevEpoch;
  const epoch = prevEpoch + 1;
  setMeta(db, 'policy_digest', digest);
  setMeta(db, 'policy_epoch', String(epoch));
  if (prevDigest !== undefined) {
    log(`policy epoch bumped ${prevEpoch} → ${epoch} (config changed; sessions must re-validate)`);
  }
  return epoch;
}
