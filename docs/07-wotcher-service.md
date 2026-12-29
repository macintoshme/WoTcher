# 07 — WoTcher (the service)

One self-hosted process: the trust database, the two APIs, and the middleware
library. Ships as a container + one config file + one mounted data dir.

## Configuration (YAML, single file)

```yaml
site:
  origin: https://wot.example.net      # canonical origin for scoping
  service_key: /var/lib/wotcher/service.key
owner: wot1...                          # key fingerprint (03)
moderators: [wot1..., wot1...]
policy:
  anchors: []                           # extra root keys beyond Owner/Moderators
  seasoning:                            # D018 — gates vouch spread, never access
    delay: 168h                         # 0 = off; new members' edges wait
    invite_exempt: true                 # Owner/Mod-invited accounts skip the wait
  burst:                                # D018 — sole-sponsor alt-farm heuristic
    threshold: 10                       # sole-tree new handles per window
    window: 168h
    cooldown: match                     # auto-pause length (match = seasoning delay)
    auto_pause: true                    # false = flag-only (operator veto)
session:
  token_ttl: 15m
  refresh_cap: 7
  chain_window: 24h
  grant_secret: /var/lib/wotcher/grant.key   # HMAC for middleware→WoTcher grants (07-A)
  grant_ttl: 60s
verdict:
  ttl: 2m                               # knob within the 120 s protocol cap (08 T10)
governance:
  report_rate_limit: 10/d
  service_token: /var/lib/wotcher/service_token.key  # API B bearer (07-B)
storage: /var/lib/wotcher/db            # SQLite first (WAL)
witnesses: []                           # mirrors for messages (05)
```

Owner/Moderator are fingerprints; changing config is a **policy epoch
bump** (05) — verdicts carry the epoch so mid-flight sessions re-validate.

## Endpoints

### A. Extension API (public, client-signature authenticated)

Callers are browser extensions — a different origin by construction — so
these routes answer CORS preflights (reflected origin, `authorization` +
`content-type`, no `credentials`). This is safe by construction: API A
authenticates with bearer tokens and client signatures only, never
cookies, so a cross-origin request carries no ambient authority to ride.

| Route | Method | Notes |
|---|---|---|
| `/.well-known/wotcher` | GET | discovery doc: origin, policy digest, service pubkey |
| `/api/v1/snapshot` | GET | the session handle's current snapshot + slot + signed checkpoint + self-disclosures (`vouch_spread`, `override`, `sponsors` count — the subject's own state only, never others' graph; D022); `?history=1` for past versions (client audit, 05) |
| `/api/v1/snapshot` | PUT | publish full dictionary; verify seal, format, size, `base_slot` CAS (stale → `409` + current); accept → new slot + inclusion proof |
| `/api/v1/messages` | POST | signed report / revocation (05); rate-limited, visibility per 04 rules |
| `/api/v1/session` | POST | grant → session token exchange, rotation (02). Grant minting is HMAC'd middleware→WoTcher and **is** the verified-login assertion — the only path by which a handle is ever asserted |

Rate limits per key + per IP; malformed-artifact errors are structured and
versioned so clients can tell policy-reject from format-reject. The
governance reads (key-change query, report feed, trust map) live in API B
and are mod/Owner-only. **No edge enumeration exists for anyone outside
governance (D015 as amended by D019):** the only outward-facing fact the
system ever produces is the signed verdict served to the app's middleware
at sign-in. The moderation carve-out (D019): mods/Owner may *trace* the
trust graph — per-subject ancestry and the site-wide map, so a
one-sponsor-with-N-fresh-leaves burst is visible as a shape — because a
moderator who cannot see why an account has access cannot moderate. Three
guardrails keep it moderation, not export: every map/ancestry render is
**logged to the audit trail** (mod key, subject root, time); the map is a
rendered view over per-subject queries, **never a bulk `/graph` JSON
endpoint**; and 08 T15 records the widened blast radius (a stolen mod
session can now see the site's publish-set graph — detected via audit,
answered by mod-key revocation).

### B. App/middleware API (service-token authenticated)

| Route | Method | Notes |
|---|---|---|
| `/api/v1/verdict` | POST | `{key or handle, origin}` → signed verdict (05). Called by middleware only |
| `/api/v1/invite` | POST | Owner-signed invite create/revoke (04) |
| `/api/v1/governance/*` | GET | read-only case/vote feed; "handles whose key changed recently" (read-path only, D013); **flagged-sponsor list**, per-subject **ancestry view**, and the site-wide **trust map** (mod/Owner only, rendered not exported, every view audited — D019) |
| `/api/v1/governance/actions` | POST | mod/Owner governance actions, each a logged record: clear or extend a vouch-spread pause (D018), per-account seasoning override, ban-as-governance-entry (a vote on a subject outside the mod's book — 06) |

The middleware library (npm package) wraps B: `wotGuard(opts)` — reads the
principal the app's authn middleware set, resolves identity (02), calls
verdict, allows/denies with a stock 403 page (copy must state that a
vouch becomes effective once its author's plugin next syncs — publishing
is pull-based, never pushed; nudging a voucher out-of-band is the
documented recovery). Apps that skip the library
still work over raw HTTP B.

### Deployment shapes (how apps meet the guard)

Two supported shapes, same protocol:

- **Embedded library** (v1 reference): `wotGuard` runs inside the app's
  request pipeline, behind its authn middleware — natural for apps that
  can take a dependency.
- **Proxy guard**: for apps that cannot be modified (many self-hosted
  single binaries), the guard is a reverse proxy *in front* of the app.
  The app's authn proxy/outpost sets identity headers on proxied
  requests; the guard reads the identity, mints the session grant,
  checks verdicts per-request against the 120 s cache before proxying,
  and serves `/.well-known/wotcher` on the app's origin. Hard rules for
  this shape: identity headers are trusted **only** from the authn
  outpost's address; only the **verified** email attribute may become a
  handle (08 T9 — unverified assertions break the model, and this is the
  shape most likely to get it wrong); and the app is reachable by
  nothing except the guard.

### C. Admin (local-first, Owner-key authenticated)

CLI + local-only HTTP for config diff/apply, moderator edits, history
export, checkpoint audit. Every admin action is a signed message where
possible, so governance history includes the Owner's own actions.

## Non-goals for the service

- No user passwords. The WoTcher never holds authenticatable secrets except
  its service key. (A DB dump ≠ impersonation power — 08's headline test.)
- No outbound calls to other WoTchers in v1 (except configured witnesses).
  "Fediverse of trust" is the dream; cross-instance sync is a later protocol.

## Verification placement (implementation rule)

Validate at ingestion (clean errors, early rejection) **and re-verify at
derivation/evaluation time** (03's mailbox rule). Evaluation must treat
stored snapshots and messages as untrusted input: storage is reachable
outside the API without code execution — SQL injection, DB-file
permissions, tampered backup restores, live swaps (08 Tier 1) — so an
unsigned or mis-signed artifact must be inert no matter how it entered the
file. The unforgeability gate (08/1) assumes exactly this.

Out of scope: an attacker who can execute code on or read secrets from the
host (08 Tier 0) — the service key lives on disk and they can sign valid
checkpoints themselves. File permissions and service-key custody are
hygiene that delays reaching Tier 0; they are not trust boundaries.

## Reference stack

- TypeScript/Node 22+, Hono (or Fastify), SQLite (WAL), `@noble/curves` +
  `jcs` canonicalization, Argon2id via WASM in the ext, zod schemas per
  artifact type (snapshot, message) with `strip: false` + explicit
  unknown-field rejection (05).
- Reference implementations double as conformance tests: the verifier library
  is shared with the extension codebase so "what valid means" is one codebase.

## Operations

- Backups = SQLite snapshots + exported checkpoints; a restored WoTcher
  re-verifies every stored snapshot/message on boot and alarms on
  mismatch.
- Metrics: verdict latency, snapshot/message accept/reject rates,
  checkpoint growth, session rotation caps hit. No identity PII in
  metrics/logs beyond key ids.
