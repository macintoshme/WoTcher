# Open Questions & Decision Log

Undecided design decisions. Blocking items gate Phase 0/1. When decided, move
the entry to the decision log (bottom) with a one-line rationale and update
the affected normative docs.

## Blocking (Phase 0/1)

None. The last three blockers were decided 2026-12-28 (D014–D016); docs
03–05 are frozen pending the Phase 0 security review.

## Non-blocking

1. **Session token format:** opaque + server state (v1) vs signed JWT —
   revisit when HA WoTchers must verify without shared state.
2. **Discord identity claims:** OAuth at the WoTcher (Discord app per site,
   ops burden) vs app-relayed claims. Defer past email handles.
3. **Witness set** for withheld-record protection (05 residual): who runs
   mirrors, Owner-only?, do witnesses gossip?
4. **Backup format versioning & KDF migration path** (Argon2id params will
   age; include format version + re-encrypt-on-open).
5. **Firefox/Safari/mobile:** ~~Firefox MV3 is the easy win~~ — Firefox
   shipped (D023). Safari/mobile remain open: keyless paths differ in what
   they can prove (T9/T13 partly assume plugin presence).
6. **Shared NAT/CGNAT communities:** IP rate limits punish them; document
    guidance for Owner config.
7. **Free-mail policy knob:** Owner option to refuse gmail-class handles at
    first publish (anti-Sybil). Ship as config?
8. **Verdict caching at middleware:** 120 s TTL means a call per session
    start; acceptable? Batch verdicts endpoint for busy apps?
9. **Service key custody:** plain file (v1 default) vs env-var + 0600
    perms vs external KMS later. Not a trust boundary (08 Tier 0) — choose
    whatever makes ops least likely to accidentally bundle it into backups.
10. **Account erasure vs the append-only history:** what does "delete my
    data" mean when a handle's signed snapshots must persist to keep the
    graph auditable (04)? Proposal: tombstone handle↔key pointers and
    serve deletion requests as key revocation (snapshots stop counting),
    leaving pseudonymous key-id artifacts in history. Needs legal
    sanity-check.
11. **Alias clustering for admins (post-v1, consequence of D014):** detect
    likely-same-mailbox handles (dot/plus variants) and let Owner policy
    act on the cluster (flag, rate-limit, require extra vouches).
    Deliberately *not* protocol-level identity merging.
12. **Trusted-activity notifications (post-v1, per D015):** ping WoTched
    when someone in my book changes their vote about someone *also in my
    book*. Noteworthy = demotions / `Untrusted` votes touching my circle;
    silent when a friend merely trusts a mutual (not noteworthy). The
    narrow scope is load-bearing: notifying on *any* edge my friends write
    would rebuild the graph client-side and violate D015.

## Brainstorm: project naming (user decision 2026-12-28: keep current names,
collect alternatives cheaply for now)

Current: **WoTched** (extension) / **WoTcher** (service). Kept; risk of
confusion acknowledged (docs 02/README enforce vocabulary).

Service-side candidates (the gate/keeper): Vigil, Warden, Porter, Concierge,
Doorman, Turnstile, Sigil, Trustd.
Extension-side candidates (the witness/voucher): Witness, Notary, Vouch,
Envoy, Ledger-of-Friends (joking), Surety.
Umbrella candidates: Web of Trust (descriptive), Kinship, Kindred, Vouchweb.

## Decision log

- D001 (2026-12-28): Identity for access is **inherited** from the site's
  auth middleware (OAuth → email); reputation is email-keyed; user keys
  sign the votes. (03)
- D002 (2026-12-28): Governance = Moderator majority-of-cast votes, latest
  per mod wins, strict majority decides, **tie leaves state unchanged**,
  fail-closed solo-mod exclusion accepted, no grace period, no federation,
  no continuous-access guarantee. (04; supersedes earlier weighted/quorum
  draft)
- D003 (2026-12-28): Server = untrusted mailbox: decisions computed only
  from signature-verified records; append-only log + Merkle checkpoints +
  per-key hash chains; client re-push as repair. (05; granularity amended
  by D011 — snapshots + slot CAS replace per-record signing and chains)
- D004 (2026-12-28): Extension never required for access; required to
  vote/vouch/report. Session token = post-double-middleware capability for
  the public extension API, rotation-capped; not an access credential.
  (02)
- D005 (2026-12-28): Docs live in `docs/` at workspace root, outside both
  code repos; normative docs 03–05, changes version the protocol.
  (Location superseded by D017.)
- D006 (2026-12-28): Access evaluation = rooted graph: roots are
  Owner/Moderators (config); class propagates along signed edges from
  vouch-capable (Trusted+) issuers; effective level = strongest single
  vouch; no depth limit; disconnected rings get nothing. (04)
- D007 (2026-12-28): Docs + root AGENTS.md stay untracked in `wot/` for
  now (no third repo, not moved into WoTcher).
- D008 (2026-12-28): Threat model formalized as an adversary ladder —
  Tier 0 (host/code owner) explicitly OUT of scope (holds the service key
  ⇒ *is* the service; GPG/SSH/Signal precedent); Tier 1 (data-only writer:
  SQLi, file perms, backup restores) fully mitigated by verify-on-read, at
  zero marginal cost since records are signed anyway; Tier 2 (malicious
  operator, honest code) detected not prevented (checkpoints/witnesses,
  CT precedent). Verify-on-read adopted as a hard implementation rule.
  (08, 07)
- D009 (2026-12-28): No client-evaluation mode — v1 or ever. Evidence for
  access lives server-side, addressed to handles: authentication is the
  recovery path, so device loss costs nothing but the voucher role
  (backup). Publish-consent in the wizard is the permanent privacy
  boundary. Wallet/ZK designs rejected on simplicity + fragility (the
  grandma test). (02, 04, 08)
- D010 (2026-12-28): The client key is an **indicator, not a gate**, for
  identity continuity. Bind = key publication (DKIM-style lookup). Key
  change at re-bind → loud error on the old key's next sync + binding
  history in mod views; challenge window, supersede ceremony, and config
  knobs deleted (fixes the just-bound-plugin lockout and honest-rotation
  friction). Credential theft = email parity, accepted. Received votes
  follow the handle's current binding immediately. **Record signatures and
  verify-on-read (D003) unchanged** — they seal *who said what*, which an
  indicator for *who is speaking* cannot cover: in a forgery the key never
  changes. (02, 03, 04, 08)
- D011 (2026-12-28): Trust state travels as **whole signed snapshots** —
  one dictionary per handle per site, sealed as one object (DKIM seals the
  message, not the headers). Per-entry signatures, hash chains,
  bind/attest/retract record types, and the re-sign handshake are deleted;
  slot CAS (`base_slot`) replaces chains for replay + lost-update safety;
  `site` origin-binding replaces `sites` scoping; the bind becomes
  emergent (a snapshot published over a verified-login token *is* the
  bind); mod snapshot entries double as governance votes. D003
  verify-on-read preserved at snapshot granularity. (02–08)
- D012 (2026-12-28): **Cryptographic identity enforcement is out of
  scope.** The goal is a community that can react by untrusting, not keys
  bound to bodies. Compromise response is social: counter-rebind (last
  valid write wins), mod untrust (fail-closed), site password reset. The
  takeover alarm's "that wasn't me" files a signed report and shows that
  guidance; one-click key revocation stays only for the key-compromise
  case. (03, 04, 08)
- D013 (2026-12-28): **Server indifference on the write path; mild
  read-path visibility.** A new key sealing a handle is just another
  accepted artifact — no gate, ceremony, or knob. Detection is primarily
  client-side (pointer moved → takeover alarm); moderators keep read-only
  queries ("key changed recently"; Phase-4 rebind × vouch-spike flag).
  Chose mild over strict so the single-device zero-witness case has a
  human backstop; reversible by deleting two governance queries.
  Consistent with D010/D012. (03, 07, 08)
- D014 (2026-12-28): **No alias folding.** Distinct deliverable emails are
  distinct identities; handles compare only casefolded + IDN-normalized
  (compliant mailbox equality — case variants are an impersonation vector,
  not separate people). Dot/plus variant farming fragments only the
  farmer's own reputation, and unrooted variants gain nothing (04/06);
  admin-side alias *detection* with Owner policy is post-v1
  (non-blocking #11). (05, 08)
- D015 (2026-12-28): **Edges are private; verdicts are the only public
  fact.** No edge enumeration in any API; the sole outward-facing output
  of a login is the signed verdict to the app middleware. Exception: Mods
  see a subject's sponsor context inside governance views (case-by-case,
  moderation necessity). Friend trust-activity notifications are post-v1,
  narrowly scoped to votes touching my own contacts (non-blocking #12).
  (Amended by D019: the moderation map.) (07)
- D016 (2026-12-28): **New relationships default to `Trusted`** — user
  judgment over friction-by-default; the wizard note offers
  `PoorJudgement` ("if you don't trust this person to provide trust to
  others, set them to PoorJudgement"). Accepted consequence (08 T1): a new
  contact has vouch-power immediately; rooting remains the Sybil defense;
  T1's mitigation no longer claims the old default as protection.
  Consistent with D010/D012. (04, 06, 08)
- D017 (2026-12-28): Planning docs live in `WoTcher/docs/` (moved from the
  workspace root, superseding D005's location — content unchanged). The
  WoTcher repo is the canonical home: the service owns the wire format,
  governance semantics, and threat posture. WoTched references the docs
  cross-repo (`../WoTcher/docs/` in the workspace). (README, AGENTS files)
- D018 (2026-12-28): **Seasoning + sole-sponsor burst heuristic** (04/07)
  against T1's alt-account variant (a Trusted insider minting rooted alts;
  D014+D016 make it trivial). `policy.seasoning.delay` (default 168h,
  invite-exempt, mod-overridable) delays a new member's vouch *spread* —
  never their access; `policy.burst` flags a sponsor who is sole sponsor
  of ≥ threshold (default 10) newly created handles in a window
  (registrations, not edge additions; a second sponsor edge drops the
  handle and its sole-tree permanently; dormant until the site has
  2 × threshold rooted accounts) and auto-pauses their spread for a
  matching cooldown. Constitution: every automatic penalty is **loud**
  (client learns `vouch_spread` from its own sync status — an invisible
  penalty does not exist in this system), **self-expiring**, and
  **mod-clearable**; and every default is a knob — values are policy
  opinions, the config is the operator's veto. Resolution stays social:
  untrusting the sponsor severs the whole burst at once (04). Consistent
  with D010/D012/D016. (03, 04, 05, 06, 07, 08, ROADMAP)
- D019 (2026-12-28): **Moderation map carve-out (amends D015).** Mods and
  Owner may *trace* the trust graph — per-subject ancestry and the
  site-wide map — because a moderator who cannot see why an account has
  access cannot moderate, and a one-sponsor burst is visible as a shape.
  Guardrails: every render audit-logged; rendered views over per-subject
  queries, never a bulk `/graph` export; widened blast radius of a
  stolen mod session recorded as 08 T15. Still no edge enumeration for
  anyone outside governance. (06, 07, 08)
- D020 (2026-12-28): **Three underspecifications settled while building
  `packages/protocol` (Phase 0).** (a) `policy.anchors` (07) root the
  given keys as **Trusted**: they can vouch and are rooted, but hold no
  governance vote — only Owner/Moderators do. (b) Governance ties are
  **fail-closed**, matching 04's worked example: one `untrusted` mod
  entry stands until strictly more `allow` than `deny` votes align;
  "tie = no change" means the denial persists, not "fall back to the
  graph class." (c) **One handle per signer key per site**: entries may
  address a handle or a key id, and both spellings resolve to one entity;
  the evaluator rejects (loudly, as a bug) one key bound to two handles
  or two snapshots for one handle — the service enforces both at
  ingestion. (04, 07, packages/protocol)

- D021 (2026-12-28): **Invite mechanism, settled while building Phase 2**
  (04 "Onboarding a stranger" step 3; 07 `/api/v1/invite`). (a) An invite
  is a signed message artifact `{op: create|revoke, sub: handle, code,
  exp}`. It is minted by the operator with the **Owner key held on disk**
  (`wotcher invite`) and published to the WoTcher with the service token;
  the server verifies the seal and Owner signer but cannot forge invites
  any more than it can forge snapshots. Only the Owner signs them (07's
  table says "Owner-signed"; widening to Moderators would be a config
  knob, not added now — reconfirmed deliberately 2026-12-29: Owner-only). (b) While a `create` stands — un-revoked, before
  `exp` — it classes its `sub` **Trusted** exactly like an anchor
  (evaluator `invitedHandles`, same mechanism as D020a); governance deny
  still overrides it. (c) Redemption: the first session grant carrying
  `invite_code` spends the code (single-use, 04): the handle gains
  `invite_exempt` (skips D018 seasoning) and the endorsement becomes
  **persistent** — surviving `exp` — because redemption can never be the
  gate for a keyless invitee: it only makes the invite permanent. A
  `revoke` record cuts the class regardless of redemption. A
  wrong/expired/spent code never blocks login (08: no silent penalties);
  misuse is audited, and only `email_verified` gets T9-style hard
  refusal. (04, 05, 07, packages/protocol, packages/server)

- D022 (2026-12-29): **The journal IS the governance transcript** (settled
  while building Phase 4). (a) Pauses, clears, and seasoning overrides are
  signed `governance` message artifacts — `{kind: 'governance', op:
  'pause'|'clear'|'seasoning', sub, until}` (`until` required except
  `clear`) — journaled verbatim like every other record. There are no
  mutable "paused until" columns: derived state re-plays the journal, so
  the Phase-4 gate (transcript fully reconstructable from the log) holds
  by construction, and an export replays into identical governance state.
  (b) Governance acts enter ONLY via `POST /api/v1/governance/actions`
  (API B, service token; signer must be the Owner or a configured
  Moderator). API A `/api/v1/messages` rejects `kind: 'governance'`: a
  member, even a Moderator's key used over the member door, cannot inject
  a pause. (c) **A pause is not severance** (04's constitution + 08/7's
  "surviving alts"): an active pause gates propagation issuer→X as a
  directed pair for entities whose first-seen postdates the cutoff (the
  firing anchor for auto-pauses, the act's `published_at` for manual
  ones); edges that already existed keep class. Whole-handle gates remain
  seasoning-only. The dormancy floor (rooted count ≥ 2 × threshold) is
  measured with NO pair gates — gating may never move its own floor.
  (d) Act semantics: latest act per subject wins in journal order;
  `clear` retires manual pauses AND suppresses burst firing until the
  sole-tree regrows (never touches seasoning — that has its own act, and
  `seasoning until: 0` is the explicit now-exempt knob); a manual pause
  displays above an auto-firing one; Owner-rooted sponsors are flagged
  but never fire (launch posture); `cooldown: 'match'` ties pause expiry
  to the seasoning delay so pauses self-heal as leaves age out of the
  window. (e) Subjects see their own governance state on API A responses:
  `override` and `sponsors` (COUNT of live sponsor-level edges into them,
  never identities) — the client's never-silent constitution and the
  wizard sole-sponsor warning (06) read these; D019's graph carve-out is
  untouched. (04, 05, 07, 08, packages/server)
- D023 (2026-12-29): **Firefox support** (settles non-blocking #5's
  Firefox half). (a) Floor: **ESR 140** — Ed25519 WebCrypto needs 129,
  `data_collection_permissions` needs 140; the gecko build is generated
  by `WoTched/build.mjs --firefox` into its own `dist-firefox/` so the
  Chrome artifact stays byte-identical. (b) **No webextension-polyfill**:
  Firefox MV3 serves `chrome.*` natively, so the only real work is the
  dual background key (`service_worker` + `scripts`) — Firefox runs the
  event page, and MV3 statelessness discipline makes the same bg fit
  both. (c) The Firefox gate is a **real browser, not emulation**:
  `web-ext lint` (0 errors, CI-enforced) plus a smoke lane that installs
  the built zip into a real ESR and drives the actual popup — identity
  ceremony, address-book write, and a full-restart persistence assert
  (key id + book must survive). Playwright cannot load add-ons in
  Firefox, and release Firefox refuses driver navigation into
  `moz-extension://` and denies chrome-scope scripting without system
  access (measured, release builds honour the gate), so a test-only
  companion add-on surfaces `popup.html` as a tab and the harness drives
  it from content scope; sandboxes that cannot execute webextension code
  skip the walk with a stated reason, CI hard-fails. The protocol story
  (join/grants/publish) stays Chromium-only: **Chromium proves the wire
  and the UI, Firefox proves the platform fit.** (d) Safari/mobile stay
  post-MVP (06; keyless paths unaffected — they are server-side). (06,
  WoTched)
- D023 amendment (2026-12-29, measured landing the smoke lane): two build
  details in D023(b)/(c) were wrong. (1) The dual background key is
  **harmful**, not sufficient: `service_worker` wins when both keys are
  present, and ESR (MV3 service workers disabled) then installs the add-on,
  reports it active, and **never boots it**. The Firefox manifest ships
  `background.scripts` only. (2) The test-only companion add-on is dropped:
  `management.getAll()` never reveals an extension's base URI to callers
  without host permission for `moz-extension://` — a permission nobody can
  declare — so the companion could never open WoTched's popup. The blessed
  path is Marionette's **chrome context**, unlocked on release builds by
  `--remote-allow-system-access` (measured on ESR 153 and 156): the harness
  reads the extension's `moz-extension` UUID, opens `popup.html` via
  `gBrowser.addTrustedTab`, drops back to content scope, and drives the
  popup with its full privileges. (c)'s skip clause reads accordingly: the
  walk skips outside CI only when add-on UI cannot be surfaced, with a
  stated reason; CI still hard-fails. The lane tracks **current ESR** (153
  at landing; the 140 floor stands as the compat claim, and the walk also
  passes on release 156 via temporary install + keepStorage).
