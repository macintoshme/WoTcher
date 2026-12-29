import type { Snapshot } from './schema.js';
import { verifySnapshot, type VerifyContext } from './verify.js';

/**
 * Deterministic trust evaluation (04). "What the graph says" must be
 * identical on every honest verifier (05: Canonical trust state): pure
 * functions over verified current snapshots + config, no clock, no I/O.
 */

export type TrustClass = 'owner' | 'moderator' | 'trusted' | 'poor-judgement' | 'untrusted';

/** Lattice: untrusted sits ABOVE "no class" on purpose — an Untrusted vote
 * from a capable issuer is *worse than no record* (04), and monotone growth
 * of class keeps propagation cycle-safe (04: "converges monotonically"). */
const RANK: Record<TrustClass, number> = {
  untrusted: 1,
  'poor-judgement': 2,
  trusted: 3,
  moderator: 4,
  owner: 5,
};
export function classRank(c: TrustClass | null): number {
  return c === null ? 0 : RANK[c];
}
const rankToClass = Object.fromEntries(Object.entries(RANK).map(([k, v]) => [v, k])) as Record<number, TrustClass>;
const maxClass = (a: TrustClass | null, b: TrustClass | null): TrustClass | null => {
  const best = Math.max(classRank(a), classRank(b));
  return best === 0 ? null : rankToClass[best];
};
const entryClass = (level: Snapshot['entries'][string]['level']): TrustClass =>
  level === 'trusted' ? 'trusted' : level === 'poor-judgement' ? 'poor-judgement' : 'untrusted';

export interface EvalConfig {
  /** key fingerprints from config (07) — never emails/usernames */
  ownerKeyId: string;
  moderatorKeyIds: string[];
  /**
   * Extra roots (07 policy.anchors). Their class is undefined in the docs —
   * this implementation roots them as `trusted` (rooted + vouch-capable,
   * no governance vote). Recorded in OPEN-QUESTIONS D020.
   */
  anchorKeyIds?: string[];
  /** Handles whose vouch *spread* is gated (D018 seasoning/pause). The
   * service computes account age / pause state; the evaluator just obeys. */
  spreadGatedHandles?: string[];
  /**
   * Directed spread gates (D022): edge issuer→subject does not propagate.
   * The service uses these for spread pauses, which must hold propagation
   * to handles created *during* the pause while existing edges keep their
   * class — a pause is not severance (04/08/7: alts survive an auto-pause;
   * untrusting is the severing act). The service knows creation times,
   * so it computes the pairs; the evaluator stays clock-free and obeys.
   */
  spreadGatedPairs?: { issuer: string; subject: string }[];
  /**
   * Handles with a currently-valid Owner invite (D021). The service checks
   * signer/exp/redemption against the journal; here they root as `trusted`
   * exactly like anchors — the invite *is* a root-level endorsement (04).
   */
  invitedHandles?: string[];
  /** Key ids with a published revocation: their snapshots stop counting
   * on sight (05). */
  revokedKeyIds?: string[];
}

/** One handle's CURRENT, signature-verified snapshot at this site. */
export interface CurrentSnapshot {
  handle: string;
  signerKeyId: string;
  snapshot: Snapshot;
}

export type Override = 'none' | 'denied' | 'restored';

export interface SubjectVerdict {
  subject: string; // entity name: handle, or key id while unbound
  pointer: string | null; // bound signer key id, if any
  class: TrustClass | null;
  override: Override;
  access: boolean;
  vouchCapable: boolean;
}

export interface EvalResult {
  subjects: Record<string, SubjectVerdict>;
}

/**
 * Evaluate. Constraint (service-enforced pointer rule, noted D020): one
 * handle per signer key per site; inputs must carry at most one snapshot
 * per handle (the latest accepted — slot history is the service's job).
 */
export function evaluateGraph(input: { snapshots: CurrentSnapshot[] }, cfg: EvalConfig): EvalResult {
  const snapshots = [...input.snapshots].sort((a, b) => (a.handle < b.handle ? -1 : 1));

  // pointers: handle ↔ key id (05: the pointer is the signer of the
  // latest accepted snapshot). Entries addressing a key id resolve to the
  // handle bound to it, so class attaches to the entity, not the spelling.
  const kidToHandle = new Map<string, string>();
  const byHandle = new Map<string, CurrentSnapshot>();
  for (const s of snapshots) {
    if (byHandle.has(s.handle)) throw new Error(`evaluate: duplicate snapshot for handle ${s.handle}`);
    byHandle.set(s.handle, s);
    if (kidToHandle.has(s.signerKeyId) && kidToHandle.get(s.signerKeyId) !== s.handle) {
      throw new Error(`evaluate: key ${s.signerKeyId} bound to two handles`);
    }
    kidToHandle.set(s.signerKeyId, s.handle);
  }
  const entity = (node: string): string => kidToHandle.get(node) ?? node;

  const revoked = new Set(cfg.revokedKeyIds ?? []);
  const gated = new Set(cfg.spreadGatedHandles ?? []);
  // directed gates, resolved to entities so both address spellings bind (D020c)
  const gatedPairs = new Set(
    (cfg.spreadGatedPairs ?? []).map((p) => `${entity(p.issuer)}\u0000${entity(p.subject)}`)
  );
  const active = snapshots.filter((s) => !revoked.has(s.signerKeyId));

  const ownerE = entity(cfg.ownerKeyId);
  const modEs = new Set([cfg.ownerKeyId, ...(cfg.moderatorKeyIds ?? [])].map(entity));
  const anchorEs = new Set((cfg.anchorKeyIds ?? []).map(entity));
  const invitedEs = new Set(cfg.invitedHandles ?? []); // already normalized handles (04)

  // subject universe: roots + issuers + every entry target
  const subjects = new Set<string>([
    ownerE,
    ...modEs,
    ...anchorEs,
    ...invitedEs,
    ...snapshots.map((s) => s.handle),
  ]);
  for (const s of snapshots) for (const node of Object.keys(s.snapshot.entries)) subjects.add(entity(node));

  const nodeNamesOf = (e: string): string[] => {
    const names = new Set<string>([e]);
    const snap = byHandle.get(e);
    if (snap) names.add(snap.signerKeyId);
    return [...names];
  };

  // -------- governance overrides (04): mod votes ARE snapshot entries ----
  const voteOf = (voterE: string, subjectE: string): 'deny' | 'allow' | null => {
    const voterSnap = byHandle.get(voterE);
    if (!voterSnap) return null; // absent = neutral (04/D011)
    for (const name of nodeNamesOf(subjectE)) {
      const entry = voterSnap.snapshot.entries[name];
      if (entry) return entry.level === 'untrusted' ? 'deny' : 'allow';
    }
    return null;
  };
  const overrides = new Map<string, Override>();
  for (const subjectE of subjects) {
    if (subjectE === ownerE) {
      overrides.set(subjectE, 'none'); // the Owner is not governable by mods
      continue;
    }
    const ownerVote = voteOf(ownerE, subjectE);
    let deny = 0;
    let allow = 0;
    for (const modE of modEs) {
      if (modE === subjectE) continue;
      const v = voteOf(modE, subjectE);
      if (v === 'deny') deny++;
      else if (v === 'allow') allow++;
    }
    if (ownerVote === 'deny') {
      overrides.set(subjectE, 'denied'); // Owner override is unilateral (04)
      continue;
    }
    if (ownerVote === 'allow') {
      // Owner's allow is an OVERRIDE only when it stands against a deny
      // (04: "unilateral override of any Moderator decision"). With mods
      // silent it is just the Owner's vouch — a graph edge, not a
      // governance event.
      overrides.set(subjectE, deny > 0 ? 'restored' : 'none');
      continue;
    }
    // 04 Governance, fail-closed reading: a deny stands until strictly more
    // allows than denies ("1-0 out; 1-1 STILL out, tie = no change; 2-1
    // restored"). With no denials there is nothing to flip: 'none'.
    overrides.set(subjectE, allow > deny ? 'restored' : deny > 0 ? 'denied' : 'none');
  }

  // -------- rooted class propagation (monotone fixpoint) -----------------
  const classes = new Map<string, TrustClass | null>();
  const bump = (e: string, c: TrustClass): void => {
    classes.set(e, maxClass(classes.get(e) ?? null, c));
  };
  bump(ownerE, 'owner');
  for (const m of modEs) if (m !== ownerE) bump(m, 'moderator');
  for (const a of anchorEs) bump(a, 'trusted');
  for (const i of invitedEs) bump(entity(i), 'trusted'); // D021: invite = root-level endorsement

  let changed = true;
  while (changed) {
    changed = false;
    for (const s of active) {
      const issuer = entity(s.handle);
      const issuerClass = classes.get(issuer) ?? null;
      if (classRank(issuerClass) < RANK.trusted) continue; // PJ/Untrusted edges never count
      if (gated.has(s.handle)) continue; // D018: spread paused/seasoning — edges stored, not spread
      if (overrides.get(issuer) === 'denied') continue; // override-demoted below Trusted
      for (const [node, entry] of Object.entries(s.snapshot.entries)) {
        const target = entity(node);
        if (gatedPairs.has(`${issuer}\u0000${target}`)) continue; // D022: paused edge holds, class stays put
        const next = maxClass(classes.get(target) ?? null, entryClass(entry.level));
        if (classRank(next) > classRank(classes.get(target) ?? null)) {
          classes.set(target, next);
          changed = true;
        }
      }
    }
  }

  // -------- verdicts ------------------------------------------------------
  const subjectsOut: Record<string, SubjectVerdict> = {};
  for (const subjectE of [...subjects].sort()) {
    const cls = classes.get(subjectE) ?? null;
    const ov = overrides.get(subjectE) ?? 'none';
    const access =
      ov === 'denied' ? false : ov === 'restored' ? true : classRank(cls) >= RANK['poor-judgement'];
    // 'restored' restores ACCESS; it never upgrades vouch power above what
    // the graph class grants (recorded D020 — restore ≠ re-root).
    const vouchCapable =
      classRank(cls) >= RANK.trusted && ov !== 'denied' && !gated.has(subjectE);
    subjectsOut[subjectE] = {
      subject: subjectE,
      pointer: byHandle.get(subjectE)?.signerKeyId ?? kidToHandle.get(subjectE) ?? null,
      class: cls,
      override: ov,
      access,
      vouchCapable,
    };
  }
  return { subjects: subjectsOut };
}

/** Verify-then-evaluate convenience (03 mailbox rule lives here): every
 * raw artifact is signature-checked before the graph sees it. */
export function deriveAndEvaluate(
  raws: { handle: string; raw: string }[],
  cfg: EvalConfig,
  ctx: VerifyContext
): EvalResult {
  const snapshots: CurrentSnapshot[] = raws.map(({ handle, raw }) => {
    const { artifact, signer } = verifySnapshot(raw, ctx);
    return { handle, signerKeyId: signer.kid, snapshot: artifact };
  });
  return evaluateGraph({ snapshots }, cfg);
}
