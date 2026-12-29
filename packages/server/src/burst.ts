/**
 * Sole-sponsor burst heuristic (04 "Rate limits on vouch spread" #2, D018;
 * the connected Sybil variant, 08/7). Pure function over already-derived
 * facts — no clock, no I/O — so the server, a test, and a replay see the
 * exact same burst shape (05: canonical trust state).
 *
 * Definitions (04):
 *  - SPONSORSHIP: a live trusted-level edge from E to H (entries are the
 *    whole record; PoorJudgement/Untrusted edges sponsor nothing).
 *  - SOLE-SPONSORED: exactly one sponsor. A second sponsor edge EVER seen
 *    in history drops H — and its sole-tree below it — from counting
 *    PERMANENTLY ("a second sponsor edge anywhere on the path cuts the
 *    whole subtree"; history-derived, so removing the edge later does not
 *    re-admit it: a once-corroborated identity is not an alt-farm signal).
 *  - COUNT: per sponsor S, handles in S's sole-tree (direct sole-sponsor,
 *    or down a chain of sole links) CREATED inside the window. Registrations
 *    only — existing handles added as contacts never count (they already
 *    have standing).
 *  - DORMANT: below 2 × threshold rooted accounts the whole heuristic
 *    sleeps — on a young site every legitimate member looks like a farmer.
 *  - FIRING: at threshold, the anchor is the moment the count reached
 *    threshold (the threshold-th oldest in-window leaf's creation);
 *    cooldown runs from there — self-expiring, never silently extended.
 *    `auto_pause` decides whether firing pauses spread or only flags.
 *  - Owner sponsors never fire (the operator's own account/launch party);
 *    moderators DO — peers clearing each other's flags is the design (T4).
 *  - SUPPRESSION: a `clear` act (07 actions route) suppresses the current
 *    firing — but any sole-tree leaf created AFTER the clear re-arms it.
 *    Mod-clearing a farmer who keeps farming does not buy them silence.
 */

export interface BurstConfig {
  threshold: number;
  window: number; // seconds
  cooldown: number; // seconds, already resolved ('match' → seasoning delay)
  autoPause: boolean;
}

export interface BurstInput {
  /** live trusted-level sponsorship: sponsor entity → target entities */
  edges: Map<string, Set<string>>;
  /** handles EVER seen with ≥2 distinct sponsors → permanently excluded */
  everCoSponsored: Set<string>;
  /** account age anchor (first verified login or first snapshot, whichever
   * came first) — the "created" the window counts against */
  firstSeen: Map<string, number>;
  /** accounts with a graph class (rooted) — dormancy floor */
  rootedCount: number;
  owner: string; // owner ENTITY, exempt from firing
  now: number;
  cfg: BurstConfig;
  /** per-sponsor timestamp of the latest mod/Owner `clear` act */
  clearedAt: Map<string, number>;
}

export interface BurstSponsor {
  sponsor: string;
  /** sole-tree handles created in the current window */
  count: number;
  /** the in-window leaves, oldest first (the burst, as a shape) */
  leaves: string[];
  /** when the count last reached threshold (pause anchor), null if never */
  anchor: number | null;
  /** end of the auto-pause this firing implies (anchor + cooldown) */
  until: number | null;
  /** true = spread pauses now (threshold met, auto-pause on, live, not suppressed) */
  fired: boolean;
  /** true = suppressed by a clear act with no growth after it */
  suppressed: boolean;
}

export interface BurstReport {
  dormant: boolean;
  rootedCount: number;
  /** every sponsor currently at/over threshold, most leaves first */
  sponsors: BurstSponsor[];
}

export function burstReport(i: BurstInput): BurstReport {
  const dormant = i.rootedCount < 2 * i.cfg.threshold;
  if (dormant) return { dormant: true, rootedCount: i.rootedCount, sponsors: [] };

  const windowStart = i.now - i.cfg.window;
  const sponsors: BurstSponsor[] = [];

  const soleSponsorOf = (h: string): string | null => {
    if (i.everCoSponsored.has(h)) return null;
    let sole: string | null = null;
    for (const [e, targets] of i.edges) {
      if (!targets.has(h)) continue;
      if (sole !== null) return null; // ≥2 live sponsors
      sole = e;
    }
    return sole;
  };

  for (const [sponsor] of i.edges) {
    // walk S's sole-tree: every X whose ONLY sponsor is the previous node
    const tree: string[] = []; // sole-tree members below S, in BFS order
    const seen = new Set<string>([sponsor]);
    const queue: string[] = [sponsor];
    while (queue.length > 0) {
      const parent = queue.shift()!;
      for (const target of i.edges.get(parent) ?? []) {
        if (seen.has(target)) continue;
        seen.add(target); // visited — a/b mutual vouch pairs terminate here
        if (soleSponsorOf(target) !== parent) continue;
        tree.push(target);
        queue.push(target);
      }
    }

    const inWindow = tree.filter((h) => {
      const at = i.firstSeen.get(h);
      return at !== undefined && at >= windowStart && at <= i.now;
    });
    if (inWindow.length < i.cfg.threshold) continue;

    const leaves = inWindow.sort((a, b) => (i.firstSeen.get(a) ?? 0) - (i.firstSeen.get(b) ?? 0));
    // the moment this burst crossed the line: threshold-th oldest creation
    const anchor = i.firstSeen.get(leaves[i.cfg.threshold - 1])!;
    const until = anchor + i.cfg.cooldown;
    const cleared = i.clearedAt.get(sponsor);
    // a clear suppresses only while nothing in the tree is newer than it
    const grownAfterClear =
      cleared !== undefined && tree.some((h) => (i.firstSeen.get(h) ?? 0) > cleared);
    const suppressed = cleared !== undefined && !grownAfterClear;
    const fired = sponsor !== i.owner && i.cfg.autoPause && !suppressed && until > i.now;

    sponsors.push({
      sponsor,
      count: leaves.length,
      leaves,
      anchor,
      until: fired ? until : null,
      fired,
      suppressed,
    });
  }

  sponsors.sort((a, b) => b.count - a.count || (a.sponsor < b.sponsor ? -1 : 1));
  return { dormant: false, rootedCount: i.rootedCount, sponsors };
}
