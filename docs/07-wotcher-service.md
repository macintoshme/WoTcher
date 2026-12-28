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
session:
  token_ttl: 15m
  refresh_cap: 7
  chain_window: 24h
governance:
  report_rate_limit: 10/d
storage: /var/lib/wotcher/db            # SQLite first (WAL)
witnesses: []                           # mirrors for messages (05)
```

Owner/Moderator are fingerprints; changing config is a **policy epoch
bump** (05) — verdicts carry the epoch so mid-flight sessions re-validate.

## Endpoints

### A. Extension API (public, client-signature authenticated)

| Route | Method | Notes |
|---|---|---|
| `/.well-known/wotcher` | GET | discovery doc: origin, policy digest, service pubkey |
| `/api/v1/snapshot` | GET | the session handle's current snapshot + slot + signed checkpoint; `?history=1` for past versions (client audit, 05) |
| `/api/v1/snapshot` | PUT | publish full dictionary; verify seal, format, size, `base_slot` CAS (stale → `409` + current); accept → new slot + inclusion proof |
| `/api/v1/messages` | POST | signed report / revocation (05); rate-limited, visibility per 04 rules |
| `/api/v1/session` | POST | grant → session token exchange, rotation (02). Grant minting is HMAC'd middleware→WoTcher and **is** the verified-login assertion — the only path by which a handle is ever asserted |

Rate limits per key + per IP; malformed-artifact errors are structured and
versioned so clients can tell policy-reject from format-reject. The
governance reads (key-change query, report feed) live in API B — the
extension never gets a graph query. **No edge enumeration exists anywhere
(D015):** the only outward-facing fact the system ever produces is the
signed verdict served to the app's middleware at sign-in; Mods see a
subject's sponsor context inside governance views, case-by-case, as a
moderation necessity.

### B. App/middleware API (service-token authenticated)

| Route | Method | Notes |
|---|---|---|
| `/api/v1/verdict` | POST | `{key or handle, origin}` → signed verdict (05). Called by middleware only |
| `/api/v1/invite` | POST | Owner-signed invite create/revoke (04) |
| `/api/v1/governance/*` | GET | read-only case/vote feed + "handles whose key changed recently" (read-path only, D013) |

The middleware library (npm package) wraps B: `wotGuard(opts)` — reads the
principal the app's authn middleware set, resolves identity (02), calls
verdict, allows/denies with a stock 403 page (copy must state that a
vouch becomes effective once its author's plugin next syncs — publishing
is pull-based, never pushed; nudging a voucher out-of-band is the
documented recovery). Apps that skip the library
still work over raw HTTP B.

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
