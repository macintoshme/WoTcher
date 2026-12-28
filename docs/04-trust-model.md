# 04 — Trust Model

**Status: normative.** Changes here are protocol changes.

## Terminology (locked vocabulary)

- **Global address book** — the user's main book in WoTched: contacts
  (emails) with trust levels. "Global" means *the main book*, NOT a
  network-wide state. No federation exists.
- **Site address book** — per-site overlay: which entries are shared with
  which site, optionally with a site-specific level (default: inherit).
- **Snapshot** — one handle's complete published view of its book for a
  site: a dictionary of entries sealed as one object (D011). The server
  versions snapshots per handle; the latest accepted one is the handle's
  current voice.
- **Vote** — what the user sets in the book. "Reputation gets set by the
  user; it never changes behind their back; it's just a vote" — a level
  changes only when the user changes it (or removes the contact), and
  reaches a site on the issuer's next snapshot push (D011).
- **Override** — a Moderator (then Majority-of-mods) action at a site.
- **Sole sponsor** — a new handle whose only incoming edge anywhere in
  the site comes from one issuer. A *second* sponsor's edge — however
  weak, however unrooted — ends sole-sponsorship permanently. The
  extension's mirror-image warning ("exactly one link supports you") and
  the site-side burst heuristic ("Rate limits on vouch spread", below)
  are the same shape seen from opposite ends.

## Trust levels

| Level | Access | Vouch | Set by | UI |
|---|---|---|---|---|
| `Untrusted` | Denied | No | Owner of a book entry (their vote); Moderator override | Address book + governance |
| `PoorJudgement` | Allowed | **No** | Direct votes (wizard opt-out for new relationships) | Address book |
| `Trusted` | Allowed | Yes | Direct votes | Address book |
| `Moderator` | Allowed | Yes | Overrides | **Config only** |
| `Owner` | Allowed | Yes | Root of trust | **Config only** |

- `Untrusted` is worse than no record: a *vote* of Untrusted from someone
  vouch-capable poisons the target's standing until flipped back; no record
  is just neutral-but-unconnected.
- `PoorJudgement` = in the room, cannot spread access. New relationships
  default to `Trusted` (D016); the wizard note offers `PoorJudgement` as
  the one-click opt-out — "I vouch that they're real, not that they should
  gate others."

## Evaluation at a site

Roots: the Owner and every Moderator (config, 07). Edges are entries in
each handle's **current signature-valid snapshot** (05). Compute the class
of every email/key by propagation from roots:

```
class(root)                = Owner | Moderator
class(X) = max over current-snapshot entries (I → X, label L)
                where class(I) is vouch-capable (Trusted+ incl. mods/Owner):
             label L; edges from PoorJudgement/Untrusted issuers never count
             (converges monotonically — cycles self-resolve; disconnected
             rings get no class at all)
apply mod override on top (see Governance): may lower (deny) or restore.
access(X) = class ≥ PoorJudgement and not override-denied
vouch-capable(X) = class ≥ Trusted and not override-demoted below Trusted
                   and spread_ok(X)      // seasoning/pause gate, D018
```

`spread_ok` gates edges **from** a handle only (see "Rate limits on vouch
spread" below); edges **to** it are never affected, so access, keyless
users, and the grandma test never touch this gate. Roots (Owner/Moderators
from config) are always `spread_ok`.

Consequences worth stating plainly:

- **Sole-sponsor loss is by design:** delete your only Trusted sponsor (or
  vote them down) and, if nothing else roots you, your class vanishes →
  access ends. "If you are their only friend and you vote no on them, or
  lose contact and remove them, they lose access."
- **No depth limit** (any chain length from roots counts). Sybil rings
  cannot bootstrap regardless, because access must be *rooted* at
  Owner/Moderator edges — a ring of 20 new accounts is simply disconnected.
- **Effective label = the strongest single vouch** from a vouch-capable
  party (two people can disagree; the max wins; nothing "averages").
- Entries to never-published handles participate; the handle gains a
  pointer the day it first publishes a snapshot.

## Rate limits on vouch spread (D018)

Two automatic gates slow the alt-account attack (a Trusted insider minting
fresh handles, 08 T1). Both gate vouch *spread*, never access; both are
**loud, self-expiring, mod-clearable, and fully tunable** — the defaults
are policy opinions, the config is the operator's veto (07). D016 stays
intact: a new contact is `Trusted` in your book immediately; the site just
declines to *spread* it yet.

1. **Seasoning** (`policy.seasoning.delay`, default 168h): a handle's
   edges stop propagating class until the account is that old; age anchors
   on first verified login or first published snapshot, whichever comes
   first. Owner/Mod-invited accounts are exempt (`invite_exempt: true` —
   the invite *is* a root-level endorsement, and a community's launch
   party must not stall); mods can clear the gate per account.
2. **Sole-sponsor burst heuristic** (`policy.burst`): at window end
   (default 168h), count per sponsor the handles **created** within the
   window that are in the sponsor's *sole-tree* — solely sponsored
   directly, or down a chain of solely-sponsored links (the tree-growth
   generalization; a second sponsor edge anywhere on the path cuts the
   whole subtree from the count, permanently). Adding existing handles
   as contacts never counts — they already have standing. At `threshold`
   (default 10): a flagged-sponsor alert lands in the admin panel, and
   when `auto_pause` (default on) `spread_ok` flips false for `cooldown`
   (default = the seasoning delay). The heuristic is **dormant until the
   site has 2 × threshold rooted accounts** — on a young site every
   legitimate member looks like a farmer.

Constitution rules (D010/D012/D016 lineage): a `false` `spread_ok` is
**never silent** — the client learns it from its own sync status (05, 06)
and shows why, until when, and that mods can clear it early; pauses
expire on their own, and extending one is an explicit, logged governance
act. Publishing is never blocked — the words still land in the snapshot
history and stay auditable; only their propagation waits. And the real
resolution stays social: untrusting the sponsor severs the **entire
burst at once** (class is derived — nobody enumerates the alts), and the
burst cannot regrow around the cut because its only root was that node.

## Governance: the Moderator mechanic (agreed model)

Moderators are a fixed set of key fingerprints (config). Each mod's
standing vote is their **current snapshot's entry** for the subject
(absent = neutral, D011); the direction with strictly more votes decides;
**a tie leaves the previous state unchanged**. Example (3 mods):

- mod A votes `untrusted` → 1-0 → out, **immediately** (fail-closed).
- mod B votes `trusted` → 1-1 → still out (tie = no change).
- mod C votes `trusted` → 2-1 → restored (majority flips).
- Reverse from `trusted`: needs two `untrusted` votes to flip.

Accepted properties (deliberate): a single moderator can exclude anyone
anywhere on the site (fail-closed, cheap to do, humans sort it out);
restoring is harder than excluding; no grace period; no appeal machinery.
Continuous access is explicitly not a problem we solve (01).

Owner = root + unilateral override of any Moderator decision.

## Reports (the evidence channel, scoped)

Reports (free text + optional image/link, per the co-conspirator) feed
Moderator decisions and are classic attack surface (infiltrate → flood fake
reports). Rules:

1. **Signed and attributed** — no anonymous denunciation; the accused (and
   other mods) see the reporter and the full text.
2. Visible to Mods + Owner + accused only.
3. Images: optional, size-capped, stored as encrypted hash-referenced
   blobs (05); links are never fetched by the server (no SSRF, no
   reputation-bearing external content).
4. Rate limits per reporter; report volume is itself reputation-relevant
   context in the governance UI.

## Reports vs votes (don't conflate)

A user's address-book vote needs no reason and no evidence — it's their
book, their call. Governance reports are the *moderator-facing* channel and
carry the friction above.

## Onboarding a stranger

1. Stranger authenticates (no vouches yet) → deny page explains the fix.
2. **Direct vouch:** any `Trusted+` user (or a mod) can add them to their
   book and share them with the site → class appears → access.
3. **Owner invite:** signed, TTL'd, single-use link — the bootstrap path
   for a community's first members and the recovery path after the Owner
   decides someone deserves a fresh start.

## Edge lifecycle (what does and does not change an edge)

Trust is a signed snapshot, not a live relationship: **no liveness
requirement exists anywhere.** Silence is not an action.

| Event | Effect on subject's access |
|---|---|
| Issuer stops visiting / never opens the plugin again | None — their last signed snapshot stays in the site's history forever |
| Issuer changes their vote or deletes the contact | Effective when their next snapshot push lands (whole-dictionary replace, CAS) |
| Issuer publishes a revocation | Their snapshots stop counting immediately |
| Issuer vouches but hasn't synced yet | Entry not yet effective — it rides the issuer's next snapshot push; deny-page copy says so (07) |
| Site drops/alters/rolls back the snapshot history | Detectable tamper (checkpoints + client's own copy); client re-pushes |

Recovery after a genuinely dead edge (revoked key, voted out): a human
vouches again, or the Owner issues an invite — no appeals machinery (01).

Device-loss corollary (D009): a user who loses their browser keeps
**access** — entries address their handle and the evidence is server-side,
so auth is the recovery path, keyless included — but loses **vouching**:
the address book was local and the sealing key died with the browser.
Their old snapshots remain the handle's current voice until replaced
(sealed words nobody can edit — harmless); publishing again requires the
backup, or a new key whose first snapshot replaces the voice wholesale.
Backup = voucher recovery; auth = guest recovery.

The corollary rests on one rule: **entries address handles, not keys.**
An entry for `someone@example.com` reads on that handle's current
snapshot however its signer's key changed yesterday (D010/D011) — that is
what makes key loss survivable. Its mirror image (credential theft
inherits the identity until noticed) is the accepted email-parity risk
(08 T13).

## Snapshot semantics (pointer)

State travels as whole signed snapshots (D011); per-handle latest
accepted version wins; CAS (`base_slot`) prevents silent lost updates.
Deleting an entry is deleting a dictionary key and pushing — there is no
`retract` record. What the graph "says" is the deterministic derivation in
05, identical on every honest verifier.
