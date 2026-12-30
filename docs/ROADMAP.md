# Roadmap

Phases are ordered by dependency: crypto → protocol → service → extension →
governance → convenience. Each phase has a gate; don't start the next until
it passes.

## Phase 0 — Foundations (specs & walking skeleton)

- [ ] Freeze docs 03–05 (identity, trust, data model) — review with a
      security reader; resolve blocking items in OPEN-QUESTIONS.
- [x] `packages/protocol` (shared TS): canonical JSON, Ed25519 envelope,
      snapshot + message schemas (zod, unknown-field rejection), CAS
      rules, and the deterministic graph evaluator (04/05) — property
      tests on both.
- [x] Test-vector suite (JSON fixtures: valid/invalid snapshots and
      messages — broken seals, stale slots, wrong origin, unknown fields).
- **Gate:** vectors pass; two independent implementations (CLI sign, CLI
  verify) agree. *(36/36 vectors pass; `npm test` covers the CLI
  round-trip.)*

## Phase 1 — WoTcher core

- [x] Immutable slot history + message log + Merkle tree + checkpoints
      (05); SQLite.
- [x] Extension API A (07): GET/PUT snapshot (seal verify + `base_slot`
      CAS), messages, history; rate limits; session grant as the
      verified-login assertion; read-path key-change query for governance
      views (D013).
- [x] Config: Owner/Moderator fingerprints, policy, session params; policy
      epoch on change.
- [x] CLI: keygen (service/owner), config apply, log export, audit.
- **Gate:** unforgeability suite T2 + fuzz (08/1,6). A script with a full DB
  copy cannot mint a verdict. ✅ `packages/server/test/tamper.test.ts`
  (edit/re-hash/insert/delete/rollback/forged-checkpoint/secret-scan/
  forged-session) + `test/fuzz.test.ts` — 32 tests green.

## Phase 2 — Middleware & verdicts

- [x] `/verdict` endpoint; graph evaluation (04) from derived state,
      including the spread gate (`spread_ok`: seasoning + pause, D018) and
      the `vouch_spread` status on API A responses (05).
- [x] Session grant → token rotation with reuse detection (02).
- [x] npm middleware `wotGuard` + example app (OIDC demo with fake IdP).
- [x] Deny page: explains *why* + how to get vouched for (04 onboarding).
- [x] Owner invites end-to-end: `wotcher invite` mints Owner-signed
      records; `/api/v1/invite` journals them; redemption at login lifts
      seasoning; `invitedHandles` roots the invitee (D021).
- **Gate:** demo app allows Owner/invited/vouched, denies strangers, and
  reflects a re-voted-out user within one verdict TTL; replay T12 passes.
  ✔ `packages/example` (demo + e2e test) covers every claim; 104 tests
  green (protocol 45, server 47, guard 11, e2e 1).

## Phase 3 — WoTched MVP (the trust round-trip)

- [x] Key ceremony, non-extractable key, `chrome.storage`/IndexedDB book (06).
- [x] Discovery (`/.well-known/wotcher`), inventory, first-snapshot
      publish (= bind, D011), session token handling.
- [x] Address book (global) + site overlays + join wizard with **publish
      consent per entry**.
- [x] Book-edit flows with explicit confirmations; CAS sync with
      re-merge; tamper + takeover alarms (03/06); `vouch_spread` status
      surfaced (seasoning/pause copy, D018).
- [x] Encrypted backup/restore (Argon2id + AES-GCM) — local file only.
- **Gate:** end-to-end on real browsers (Chrome + Firefox): A (Trusted)
  adds+vouches B → B gets access at the site; A removes B → B locked out
  within one TTL; backup→second machine keeps identity and continues
  publishing from the current slot (05 CAS property).
  - [x] Chrome: walked in CI — `WoTched/test/e2e` boots the real service
        and demo app (`@wotcher/example-app` `e2e-site`) over real HTTPS
        with a self-signed cert, loads the unpacked MV3 build, and drives
        the full story through the popup UI, asserting the verdict and
        slot continuations server-side.
  - [x] Firefox: shipped (D023) — gecko build target with ESR 140 floor,
        `web-ext lint` green in CI (enforced, not advisory), and a real-
        Firefox smoke lane in CI: the built add-on is installed into a
        real ESR, the identity ceremony + address book are driven through
        the actual popup UI, and identity + book are re-verified after a
        full browser restart. The full join/vouch/publish story stays
        Chromium-only: Chromium proves the wire, Firefox proves the
        platform fit.

## Phase 4 — Governance & trust health

- [x] Moderator votes as snapshot entries (latest wins, majority, tie = no
      change), Owner override; audit views (04).
- [x] Reports (signed, attributed, mod-visible). *Encrypted image-blob
      storage deferred (backlog); reports carry sha256 evidence digests
      and links (05's canonical form).*
- [x] Notifications: takeover alarm, tamper alarm, override against you.
- [x] Sole-sponsor burst heuristic + admin trust map: flagged-sponsor
      list, per-subject ancestry, audited site-wide map, pause/override
      actions (04/07, D018/D019); generalizes the D013 key-change flag.
- [x] Governance-entry affordances: mod governance-only entries +
      contact-delete warning about the lost standing vote (06).
- [x] Wizard trust-health screens: the new-relationship note ("if you
      don't trust this person to provide trust to others, set them to
      PoorJudgement", D016) and **sole-sponsor warning** ("you have
      exactly one trust relationship here — if that one link goes, your
      access goes").
- **Gate:** governance transcript fully reconstructable from the log;
  Sybil simulations pass (08/2); burst detection passes (08/7);
  sole-sponsor warning verified in wizard.

## Phase 5 — Post-MVP (pick by demand)

- Direct device pairing (QR/X25519, 03) · cloud sync adapters (WebDAV
  first) · witnesses/mirrors beyond governance records · device keys (03) ·
  naming brainstorm outcomes · threshold Owners · DID/VC bridge ·
  invite-link polish.

## Cross-cutting (never done, always true)

- Docs 03–05 changes = version bumps + decision log entries.
- Security test suite grows with every phase; no phase gate without its
  tests written *first* (08).
- No identity leaks in commits, fixtures, or test vectors (AGENTS.md).
