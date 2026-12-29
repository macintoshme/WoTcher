import type { DatabaseSync } from 'node:sqlite';
import {
  evaluateGraph,
  isSnapshot,
  isMessage,
  verifyArtifact,
  VerifyError,
  type CurrentSnapshot,
  type EvalResult,
  type GovernanceAction,
  type Override,
  type Report,
  type Revocation,
  type Snapshot,
} from '@wotcher/protocol';
import { burstReport, type BurstReport } from './burst.js';
import type { Config } from './config.js';
import { audit, getMeta, handleHash, setMeta } from './db.js';
import { journalRows, type JournalRow } from './journal.js';

type EntryLevel = Snapshot['entries'][string]['level'];

/** Levels that SPONSOR (04: a PoorJudgement/Untrusted edge sponsors nothing;
 * snapshot entries can only carry these three levels — mod/Owner roots come
 * from config, never from a vote). */
const SPONSOR_LEVELS: ReadonlySet<EntryLevel> = new Set<EntryLevel>(['trusted']);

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

/** A governance act resolved to its subject entity, journal order (D022). */
export interface GovActView {
  seq: number;
  ingested_at: number;
  published_at: number;
  actor_key_id: string;
  actor_is_governor: boolean; // signer was Owner/Moderator AT INGEST (07)
  op: GovernanceAction['op'];
  sub: string; // resolved entity
  until?: number;
  digest: string; // sha256 hex of the journal's artifact text (replay check)
}

/**
 * Everything governance needs, derived once per read: the journal IS the
 * transcript (D022) — manual acts, burst firings, suppression, and the
 * graph facts they depend on are all recomputed from verified rows, never
 * from mutable columns.
 */
export interface GovernanceDerived {
  ownerEntity: string;
  moderatorEntities: string[];
  /** live (unrevoked) edges: issuer entity → target entity → level */
  liveEdges: Map<string, Map<string, EntryLevel>>;
  /** subjects EVER seen with ≥2 distinct sponsors — permanent exclusion
   * from sole-sponsor counting (04: "ends sole-sponsorship permanently") */
  everCoSponsored: Set<string>;
  /** creation anchor per entity: first verified login or first accepted
   * snapshot, whichever came FIRST (04 seasoning/burst anchor) */
  firstSeen: Map<string, number>;
  /** subjects with a graph class, measured WITHOUT burst pair gates —
   * the dormancy floor input. Measured ungated on purpose: gating may
   * never flip the floor that decided the gating (no oscillation). */
  rootedCount: number;
  dormant: boolean;
  burst: BurstReport;
  acts: GovActView[];
  /** entity → seasoning end; whole-handle gate while `now < until` */
  seasoningUntil: Map<string, number>;
  /** entity → standing spread pause (manual act or burst firing).
   * `cutoff`: propagation to entities first seen AFTER the cutoff is
   * held; existing edges keep their class — a pause is not severance. */
  pauses: Map<string, { until: number; cutoff: number; source: 'act' | 'burst' }>;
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
    private readonly policy: Map<string, { first_seen_at: number; invite_exempt: boolean }>,
    private readonly cfg: Config,
    readonly now: number,
    /** latest invite record per handle, from signature-verified journal rows */
    readonly invites: Map<string, InviteRecord> = new Map(),
    /** codes present in the redemption ledger */
    readonly redeemedCodes: Set<string> = new Set(),
    /** signature-verified governance acts (pause/clear/seasoning), journal order */
    readonly governance: { row: JournalRow; action: GovernanceAction }[] = [],
    /** governance facts derived from the journal this state was read from (D022) */
    readonly gov: GovernanceDerived = {
      ownerEntity: cfg.owner,
      moderatorEntities: [...cfg.moderators],
      liveEdges: new Map(),
      everCoSponsored: new Set(),
      firstSeen: new Map(),
      rootedCount: 0,
      dormant: true,
      burst: { dormant: true, rootedCount: 0, sponsors: [] },
      acts: [],
      seasoningUntil: new Map(),
      pauses: new Map(),
    }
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

  /**
   * The requester-visible spread state (05: `vouch_spread` rides only the
   * subject's own responses). Pause first: it's the scarier news. A pause
   * from an ACT ends at the act's `until`; a BURST pause ends at
   * anchor+cooldown — both self-expiring, both mod-clearable (D018).
   */
  vouchSpread(handle: string): VouchSpread {
    const p = this.gov.pauses.get(handle);
    if (p && p.until > this.now) return { state: 'paused', until: p.until, reason: 'moderation-review' };
    const until = this.gov.seasoningUntil.get(handle);
    if (until !== undefined && this.now < until) return { state: 'seasoning', until, reason: 'new-member' };
    return { state: 'active' };
  }

  /** Whole-handle spread gates = seasoning (a pause never whole-gates:
   * existing edges keep class; only new targets hold — 08/7 "surviving alts"). */
  gatedHandles(): string[] {
    const out: string[] = [];
    for (const [h, until] of this.gov.seasoningUntil) if (this.now < until) out.push(h);
    return out;
  }

  /**
   * Directed pause gates (D022): the sponsor's edges into every entity
   * created after the pause cutoff hold. The evaluator stays clock-free —
   * the service knows creation times, the evaluator just obeys pairs.
   */
  gatedPairs(): { issuer: string; subject: string }[] {
    const out: { issuer: string; subject: string }[] = [];
    for (const [issuer, p] of this.gov.pauses) {
      if (p.until <= this.now) continue;
      for (const [h, at] of this.gov.firstSeen) {
        if (at > p.cutoff && h !== issuer) out.push({ issuer, subject: h });
      }
    }
    return out;
  }

  /** Current governance override on a subject (04 mod mechanic) — the loud
   * half of "a false spread_ok/access is never silent" for API A. */
  overrideOf(handle: string): Override {
    return this.evaluate().subjects[handle]?.override ?? 'none';
  }

  evaluate(): EvalResult {
    return this.evaluateWith(this.gatedPairs());
  }

  /** Evaluate with an explicit pair-gate set — `[]` measures the graph as
   * it stands with no burst gates (the dormancy floor; see deriveState). */
  evaluateWith(pairs: { issuer: string; subject: string }[]): EvalResult {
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
        spreadGatedPairs: pairs,
        invitedHandles: this.invitedHandles(),
        revokedKeyIds: [...this.revokedKeyIds],
      }
    );
  }

  /** Flags view (07-B): which sponsors look like alt farmers right now. */
  flagsView() {
    return {
      dormant: this.gov.dormant,
      rooted_count: this.gov.rootedCount,
      config: { ...this.cfg.policy.burst, cooldown: this.burstCooldown() },
      sponsors: this.gov.burst.sponsors.map((s) => ({ ...s })),
    };
  }

  /** Chronological governance transcript: acts, standing votes, live
   * overrides, key changes (07-B "case/vote feed"; D019 render is audited
   * by the caller — this function is pure). */
  feedView() {
    const ev = this.evaluate();
    const governors = [this.gov.ownerEntity, ...this.gov.moderatorEntities];
    const votes: Record<string, { allow: string[]; deny: string[] }> = {};
    for (const modE of governors) {
      const snap = this.current.get(modE);
      if (!snap) continue;
      for (const [node, entry] of Object.entries(snap.snapshot.entries)) {
        const subject = this.gov.firstSeen.has(node) ? node : this.resolveEntity(node);
        const bucket = (votes[subject] ??= { allow: [], deny: [] });
        bucket[entry.level === 'untrusted' ? 'deny' : 'allow'].push(modE); // mirror voteOf (04)
      }
    }
    const overrides = Object.entries(ev.subjects)
      .filter(([, s]) => s.override !== 'none')
      .map(([subject, s]) => ({ subject, override: s.override, votes: votes[subject] ?? { allow: [], deny: [] } }));
    return {
      acts: this.gov.acts,
      votes,
      overrides,
      key_changes: this.keyChanges,
      tamper: this.tamper,
    };
  }

  /** Per-subject ancestry (D019): who sponsors X, sole or corroborated,
   * and the sole-tree hanging below X — the trace a mod runs before acting. */
  ancestryView(entityName: string) {
    const subject = this.resolveEntity(entityName);
    const ev = this.evaluate();
    const sponsors = this.sponsorsOf(subject);
    // BFS the sole-tree below the subject (same rule the burst walk uses):
    // a child counts only while its ONE and ONLY sponsor is its parent.
    const soleTree: string[] = [];
    const seen = new Set<string>([subject]);
    const queue: string[] = [subject];
    while (queue.length > 0) {
      const parent = queue.shift()!;
      for (const { subject: child } of this.childrenOf(parent)) {
        if (seen.has(child)) continue;
        seen.add(child);
        if (!this.sponsorsOf(child).every((s) => s === parent)) continue; // ≥2 → cut
        if (this.gov.everCoSponsored.has(child)) continue; // permanently cut
        soleTree.push(child);
        queue.push(child);
      }
    }
    const subj = ev.subjects[subject];
    return {
      subject,
      class: subj?.class ?? null,
      override: subj?.override ?? 'none',
      access: subj?.access ?? false,
      spread: this.vouchSpread(subject),
      first_seen: this.gov.firstSeen.get(subject) ?? null,
      sponsors,
      sole: sponsors.length === 1 && !this.gov.everCoSponsored.has(subject),
      ever_corroborated: this.gov.everCoSponsored.has(subject),
      sole_tree: soleTree,
      children: this.childrenOf(subject),
      key_changes: this.keyChanges.filter((k) => k.handle === subject),
    };
  }

  /** How many live trust links support a subject's access (06 sole-sponsor
   * warning: the SUBJECT sees only the COUNT — never who vouched). */
  sponsorCount(entityName: string): number {
    return this.sponsorsOf(entityName).length;
  }

  /** Live sponsor-level issuers INTO a subject (04 sponsorship definition). */
  private sponsorsOf(entityName: string): string[] {
    const out: string[] = [];
    for (const [issuer, targets] of this.gov.liveEdges) {
      const level = targets.get(entityName);
      if (level !== undefined && SPONSOR_LEVELS.has(level)) out.push(issuer);
    }
    return out.sort();
  }

  /** Everything a subject stands behind, live (any level). */
  private childrenOf(entityName: string): { subject: string; level: EntryLevel }[] {
    return [...(this.gov.liveEdges.get(entityName)?.entries() ?? [])].map(([subject, level]) => ({ subject, level }));
  }

  /** Site-wide map (D019): rendered view over derived state, never a
   * bulk export endpoint (the audit-logged render in api/cli is the only path). */
  trustMapView() {
    const ev = this.evaluate();
    return {
      subjects: Object.values(ev.subjects).map((s) => ({
        subject: s.subject,
        pointer: s.pointer,
        class: s.class,
        override: s.override,
        spread: this.vouchSpread(s.subject).state,
        first_seen: this.gov.firstSeen.get(s.subject) ?? null,
      })),
      edges: [...this.gov.liveEdges.entries()].flatMap(([issuer, targets]) =>
        [...targets.entries()].map(([subject, level]) => ({ issuer, subject, level }))
      ),
    };
  }

  /** Resolve a key id or handle spelling to its entity (D020c). */
  resolveEntity(node: string): string {
    for (const [h, voice] of this.current) if (voice.signerKeyId === node) return h;
    return node;
  }

  private burstCooldown(): number {
    const c = this.cfg.policy.burst.cooldown;
    return c === 'match' ? this.cfg.policy.seasoning.delay : c;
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

  // Governance inputs ride EVERY verified snapshot row (not just the current
  // voice): 04 defines sole-sponsorship over history — "a second sponsor edge
  // ever seen ... ends sole-sponsorship permanently". Pre-current bookkeeping
  // runs before the superseded-slot skip below.
  const kidToHandleAll = new Map<string, string>();
  const histVotes: { issuer: string; node: string; level: EntryLevel }[] = [];
  const snapshotFirstSeen = new Map<string, number>();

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
      // governance bookkeeping over ALL versions (see note above)
      kidToHandleAll.set(signer.kid, row.handle);
      const firstAt = snapshotFirstSeen.get(row.handle);
      snapshotFirstSeen.set(row.handle, firstAt === undefined ? row.ingested_at : Math.min(firstAt, row.ingested_at));
      for (const [node, entry] of Object.entries(artifact.entries)) {
        histVotes.push({ issuer: row.handle, node, level: entry.level });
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

  const policy = new Map<string, { first_seen_at: number; invite_exempt: boolean }>();
  const handleRows = db
    .prepare('SELECT handle, first_seen_at, invite_exempt FROM handles')
    .all() as unknown as { handle: string; first_seen_at: number; invite_exempt: number }[];
  for (const h of handleRows) {
    policy.set(h.handle, { first_seen_at: h.first_seen_at, invite_exempt: h.invite_exempt === 1 });
  }

  // redemption ledger (D021): which invite codes have been spent
  const redeemedCodes = new Set<string>(
    (db.prepare('SELECT code FROM invite_redemptions').all() as unknown as { code: string }[]).map(
      (r) => r.code
    )
  );

  // ---------------- governance derivation (D022: the journal IS the transcript) ----------------

  const ent = (node: string): string => kidToHandleAll.get(node) ?? node;

  // Creation anchor: first verified login OR first accepted snapshot,
  // whichever came FIRST (04 §seasoning/burst anchor).
  const firstSeen = new Map<string, number>(snapshotFirstSeen);
  for (const [h, p] of policy) {
    const at = firstSeen.get(h);
    firstSeen.set(h, at === undefined ? p.first_seen_at : Math.min(at, p.first_seen_at));
  }

  // Corroboration over history: a subject EVER vouched by ≥2 distinct
  // sponsors is permanently out of sole-sponsor counting (04).
  const everCoSponsored = new Set<string>();
  {
    const sponsorSets = new Map<string, Set<string>>();
    for (const v of histVotes) {
      if (!SPONSOR_LEVELS.has(v.level)) continue;
      const t = ent(v.node);
      const set = sponsorSets.get(t) ?? new Set<string>();
      set.add(v.issuer);
      sponsorSets.set(t, set);
    }
    for (const [t, set] of sponsorSets) if (set.size >= 2) everCoSponsored.add(t);
  }

  // Live edges: current voices only, revoked signers stop counting on sight
  const liveEdges = new Map<string, Map<string, EntryLevel>>();
  for (const voice of current.values()) {
    if (revokedKeyIds.has(voice.signerKeyId)) continue;
    const targets = new Map<string, EntryLevel>();
    for (const [node, entry] of Object.entries(voice.snapshot.entries)) targets.set(ent(node), entry.level);
    liveEdges.set(voice.handle, targets);
  }

  const ownerEntity = ent(cfg.owner);
  const moderatorEntities = [...new Set([cfg.owner, ...cfg.moderators].map(ent))];
  const isGovernor = (kid: string): boolean => kid === cfg.owner || cfg.moderators.includes(kid);

  // Seasoning default first; then acts overwrite in journal order —
  // "every default is a knob", the newest signed act wins (D018/D022).
  const seasoningUntil = new Map<string, number>();
  const delay = cfg.policy.seasoning.delay;
  for (const [h, p] of policy) {
    if (delay > 0 && !(cfg.policy.seasoning.invite_exempt && p.invite_exempt)) {
      seasoningUntil.set(h, p.first_seen_at + delay);
    }
  }
  const acts: GovActView[] = [];
  const manualPause = new Map<string, { until: number; cutoff: number; source: 'act' }>();
  const clearedAt = new Map<string, number>();
  for (const { row, action } of governance) {
    const sub = ent(action.sub);
    acts.push({
      seq: row.seq,
      ingested_at: row.ingested_at,
      published_at: action.published_at,
      actor_key_id: row.signer_key_id,
      actor_is_governor: isGovernor(row.signer_key_id),
      op: action.op,
      sub,
      until: action.until,
      digest: row.artifact_hash,
    });
    // A `clear` retires pauses and suppresses burst (never seasoning — that
    // has its own explicit until:0 override, so one act can't over-reach).
    if (action.op === 'clear') {
      manualPause.delete(sub);
      clearedAt.set(sub, Math.max(clearedAt.get(sub) ?? 0, action.published_at));
    } else if (action.op === 'pause') {
      manualPause.set(sub, { until: action.until!, cutoff: action.published_at, source: 'act' });
    } else {
      if (action.until === 0) seasoningUntil.delete(sub);
      else seasoningUntil.set(sub, action.until!);
    }
  }

  const gov: GovernanceDerived = {
    ownerEntity,
    moderatorEntities,
    liveEdges,
    everCoSponsored,
    firstSeen,
    rootedCount: 0,
    dormant: true,
    burst: { dormant: true, rootedCount: 0, sponsors: [] },
    acts,
    seasoningUntil,
    pauses: new Map([...manualPause].filter(([, p]) => p.until > now)),
  };
  const st = new DerivedState(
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
    governance,
    gov
  );

  // Dormancy floor = subjects holding a class WITHOUT burst gates. Measured
  // ungated on purpose: the gates must never move the floor that decides
  // them (a paused site could otherwise fall dormant and un-pause itself).
  gov.rootedCount = Object.values(st.evaluateWith([]).subjects).filter((s) => s.class !== null).length;
  const sponsorEdges = new Map<string, Set<string>>();
  for (const [issuer, targets] of liveEdges) {
    const sponsored = new Set<string>();
    for (const [t, level] of targets) if (SPONSOR_LEVELS.has(level)) sponsored.add(t);
    if (sponsored.size > 0) sponsorEdges.set(issuer, sponsored);
  }
  gov.burst = burstReport({
    edges: sponsorEdges,
    everCoSponsored,
    firstSeen,
    rootedCount: gov.rootedCount,
    owner: ownerEntity,
    now,
    cfg: {
      threshold: cfg.policy.burst.threshold,
      window: cfg.policy.burst.window,
      cooldown: cfg.policy.burst.cooldown === 'match' ? delay : cfg.policy.burst.cooldown,
      autoPause: cfg.policy.burst.auto_pause,
    },
    clearedAt,
  });
  gov.dormant = gov.burst.dormant;
  for (const s of gov.burst.sponsors) {
    // A manual pause is the operator's explicit word: it wins over the
    // auto-fire (whose until is then simply not shown; the flag still lists it).
    if (s.fired && !gov.pauses.has(s.sponsor)) gov.pauses.set(s.sponsor, { until: s.until!, cutoff: s.anchor!, source: 'burst' });
  }
  return st;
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
