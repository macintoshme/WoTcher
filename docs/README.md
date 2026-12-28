# Web of Trust — Planning Docs

A GPG-inspired web of trust for access control: instead of proving you are
human with a captcha, you prove you are *a person other known-good people
vouch for*. Bots and bad actors get filtered not by detection but by the
social cost of behaving well long enough to earn trust.

Read in order. Docs 03–05 are the normative core (identity, trust rules,
the snapshot wire format); everything else references them.

| Doc | Contents |
|---|---|
| [01-vision.md](01-vision.md) | Goals, non-goals, prior art, why now |
| [02-architecture.md](02-architecture.md) | Components, request flow, protocol overview |
| [03-identity-and-keys.md](03-identity-and-keys.md) | Identity model, key hierarchy, multi-device, backup |
| [04-trust-model.md](04-trust-model.md) | Trust levels, scoping, voting, revocation |
| [05-data-model.md](05-data-model.md) | Snapshot + message formats, canonicalization, CAS sync |
| [06-extension.md](06-extension.md) | WoTched: discovery, wizard, address book, reports |
| [07-wotcher-service.md](07-wotcher-service.md) | WoTcher: endpoints, middleware, config, ops |
| [08-threat-model.md](08-threat-model.md) | Adversaries, attack surface, mitigations |
| [ROADMAP.md](ROADMAP.md) | Phased build plan with acceptance criteria |
| [OPEN-QUESTIONS.md](OPEN-QUESTIONS.md) | Undecided design decisions + security notes |

## Core design stance (summary)

These are the load-bearing decisions; details in the linked docs.

1. **Identity is inherited; keys make it verifiable.** The site's auth
   middleware (OAuth etc.) provides identity — email. Reputation is
   email-keyed. State travels as whole signed snapshots (one dictionary
   per handle per site, DKIM-style), and **access decisions count only
   signature-verified artifacts**, so the server is a mailbox it cannot
   forge into. (03, 05)
2. **The server is untrusted.** Snapshots are client-sealed before they
   reach the WoTcher; deletions/rollbacks are detectable via Merkle
   checkpoints the extension audits on every sync. Adversary scope is an
   explicit ladder: host-level owners out of scope, data-only writers
   fully covered, malicious operators detected not prevented. (05, 07, 08)
3. **Reputation is user-set votes, shared by consent.** "Global" = the main
   address book (vs per-site overlays); a level only changes when the user
   changes it. The join wizard's publish-consent is the privacy boundary.
   No federation. (04)
4. **Access is a rooted graph.** Roots = Owner/Moderators (config); class
   propagates along signed votes from vouch-capable (Trusted+) users;
   disconnected Sybil rings get nothing. Sole-sponsor loss is intended
   behavior. New members' vouch *spread* seasons (default 168h, tunable),
   and one Trusted insider farming rooted alts trips a sole-sponsor burst
   flag + auto-pause — automatic penalties are always loud, self-expiring,
   and mod-clearable. (04, 06, D018)
5. **Governance = Moderator majority votes.** A mod's current snapshot
   entry is their standing vote; majority direction decides; tie = no
   change; solo-mod exclusion is fail-closed and immediate; restoration is
   social. No grace periods, no appeals machinery — continuous access is
   explicitly not a goal. (04)
6. **The extension is never required to browse.** It is required to vote,
   vouch, or report. After both middlewares pass, the WoTcher mints a
   rotation-capped session token for the extension API — a capability to
   write, not an access credential. (02, 07)

## Conventions

- Examples use `someone@example.com`, `https://wot.example.net`, and
  TEST-ONLY keys. Never put real identities in these docs or in code.
- A decision that changes docs 03–05 is a protocol change: bump schema
  versions and note it in OPEN-QUESTIONS.md decision log.
