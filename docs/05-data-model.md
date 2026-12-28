# 05 — Data Model

**Status: normative.** Changes here are protocol changes. Wire format for
everything the extension or middleware sends.

## Rules

1. **Canonical JSON only.** Artifacts are JSON canonicalized per RFC 8785
   (JCS) before signing. No whitespace, no ambiguous encodings.
2. **Ed25519 everywhere.** Detached signatures (JWS `b64` payloads). No
   algorithm negotiation in v1 — `alg != Ed25519` is invalid.
3. **Every artifact is self-contained and self-authenticating** — a WoTcher
   can verify it knowing only public keys.
4. **Explicit schema version.** `"v": 1` on every artifact; unknown fields
   are an error for verifiers (forgery-via-parser-confusion defense).
5. Timestamps are `uint` Unix seconds, issuer's clock; servers accept
   `now − 24h … now + 5m` and record `ingested_at` server-side. Ordering is
   resolved by **slots**, never timestamps.
6. **State travels as whole signed snapshots (D011).** The unit of trust is
   the dictionary, sealed as one object — DKIM seals the message, not each
   header. There are no per-entry signatures and no per-key hash chains.

## Two signed artifacts

### The snapshot — one handle's current voice at one site

```jsonc
{ "v": 1, "type": "snapshot",
  "site": "https://wot.example.net",  // origin-bound: replay at another site is signature-invalid
  "base_slot": 37,                    // CAS: the version this was built on (0 for first publish)
  "published_at": 1735372800,
  "entries": {
    "someone@example.com": { "level": "trusted", "since": 1730000000 },
    "wot1qqq...":          { "level": "poor-judgement" }
  },
  "sig": "<detached Ed25519 over canonical(record minus sig)>" }
```

- **No handle field.** The handle is asserted by the *session token*
  (minted only from a middleware-verified login, 07); the key is asserted
  by the signature. The **pointer** — "who speaks for handle E at this
  site" — is simply the signer of E's latest accepted snapshot (02 "Three
  pieces").
- `entries` keys are handles or key ids (`wot1<bech32-like Ed25519>`);
  handles compare **casefolded + IDN-normalized** — compliant mailbox
  equality only (D014): dot/plus variants are *distinct identities* with
  individually managed reputations, and no alias folding exists in the
  protocol; `level ∈ untrusted | poor-judgement | trusted`; `since` is a
  self-reported entry stamp, sealed with everything else, display-only.
- The dictionary is the **published view for this site** — the client
  consent-filters (06 wizard) before signing, so the seal covers exactly
  what the site is allowed to receive. Size caps on entries and bytes.
- **Moderator entries double as governance votes** (04): a mod's current
  entry for a subject *is* their standing vote; entry absent = neutral.
- Attack arithmetic: replayed snapshot → stale `base_slot` → CAS reject;
  edited entry → seal broken → inert; cross-site replay → wrong `site` →
  seal invalid *by policy* → reject.

### Messages — two small signed statements

```jsonc
{ "v": 1, "type": "message", "site": "https://wot.example.net",
  "kind": "report", "sub": "wot1...",
  "reason": "...", "evidence": ["<sha256>"], "links": ["https://..."] }   // text ≤ 4 KiB; links never fetched (04)

{ "v": 1, "type": "message", "site": "https://wot.example.net",
  "kind": "revocation", "target": "<key-id>", "reason": "compromised", "note": "optional" }
```

A published `revocation` means every snapshot signed by `target` stops
counting on sight, at every site that stores it.

## Sync = compare-and-swap

There is no handshake state, no chain head, no re-sign step. Publishing is
optimistic concurrency (client behavior in 06):

1. **GET** the handle's current snapshot, `slot`, and the signed
   checkpoint. **Audit while you're there**: re-verify the seal; if the
   current snapshot's signer is a key you do not hold → **takeover alarm**
   ("this site thinks a different key now speaks for you", 03); if your own
   latest snapshot comes back seal-broken or the checkpoint doesn't match
   the last one seen → **tamper alarm**.
2. No local edits and slot unchanged → done. *Every sync is an audit* (06).
3. Otherwise **merge** local edits into the server's current dictionary
   (subject-keyed map, trivial diff; conflicting entries resolve to the
   newer local intent — they are your own words either way), then **PUT**
   the full snapshot with `base_slot` = the slot just fetched.
4. Server verifies seal, format, size, rate limits, then **CAS on the
   slot**: accept → new slot assigned, response carries the inclusion
   proof. Stale → `409` with the current slot and snapshot; go to 1.

Two machines edited offline: the loser's PUT gets `409`, client re-merges
(re-applies local edits onto current), retries. **No server-side merges, no
CRDTs — CAS plus a client-side dictionary diff.**

### Spread status (sync metadata, not a signed artifact)

Every snapshot GET and PUT response carries the requester's own
`vouch_spread` status — plain JSON riding the response, not a sealed
record:

```jsonc
{ "vouch_spread": { "state": "seasoning",      // active | seasoning | paused
                    "until": 1735977600,
                    "reason": "new-member" } } // new-member | moderation-review
```

It describes **only the requesting handle** and is served **only to that
handle's own session** (07-A), so it widens no disclosure. It exists so
the client knows — before it pushes — to say "your vouch goes live ~DATE"
or "spread paused pending moderator review; moderators can clear it
early" (06, D018). A `seasoning`/`paused` state never blocks the PUT:
the words are still stored and audited; only propagation waits (04).

## Server-side structure: the mailbox the server can't forge into

The WoTcher keeps every accepted artifact, immutably:

- Per-handle **slot history** of snapshots (slot 0…N, each with
  `ingested_at` and signer key) and a message log with monotonic
  `log_seq`. A **Merkle tree** roots `(log_seq, hash)` pairs; the service
  key signs **checkpoints** (root, size, time) on schedule and on every
  read that matters.
- Clients fetch checkpoints and inclusion proofs during ordinary sync.
  Editing or dropping history retroactively changes checkpoints →
  **detectable** by any client holding an old one (Certificate
  Transparency's trick, per-site). Retained whole-state history is also a
  stronger audit trail than deltas: the community can see the dictionary at
  every version.
- **Evaluation counts only signature-valid current artifacts** (03's
  mailbox rule; D003 at snapshot granularity). What a Tier-1 data-only
  writer can and cannot do: edit entry text → seal broken, inert; swap in a
  crafted snapshot → cannot sign it, inert; roll a handle's current slot
  back to an older *valid* version → temporary rollback, detectable via
  checkpoints and the client's own copy, repaired by the next push.
- **Withholding is the residual attack**: a server can refuse to serve
  what it stored. Clients re-push snapshots from local copies; governance-
  critical **messages** (votes are snapshot entries, but reports and
  revocations matter to *other* people) can be pushed to Owner-configured
  witnesses. Full gossip is post-v1.

## Verdicts and session tokens (server → client)

```jsonc
// verdict — service-key signed, answers the middleware
{ "v":1, "typ":"verdict", "iss":"<service-key>", "aud":"https://app.example.net",
  "sub":"someone@example.com", "allow":true, "level":"trusted",
  "policy_epoch":17, "iat":..., "exp":... }   // exp <= iat + 120s

// session token — service-signed, bound to (identity key, origin), short TTL,
// refresh-capped per 02; opaque + server-side rotation state in v1
```

`policy_epoch` lets the middleware detect a config flip (moderator list,
anchors) and re-validate sessions after Owner changes policy.

## Canonical trust state (what evaluation reads)

State is **derived** from history, deterministically, by the shared protocol
package — "what the graph says" is identical on every honest verifier:

1. Per handle at this site: the **latest accepted snapshot** = that
   handle's current voice; the **pointer** for the handle = its signer key.
   (Keyless handles simply have no snapshots — they are still first-class
   edge targets.)
2. Filter out snapshots whose signer key has a published `revocation`.
3. Edges = entries in current snapshots, addressed to handles or key ids
   (04).
4. Mods (config fingerprints, 07): standing vote per subject = the mod's
   current snapshot entry (absent = neutral); majority semantics per 04.
5. Rooted class propagation from Owner/Moderator roots (04); mod
   overrides applied on top.

## Interop note (post-v1)

A snapshot is informally a *verifiable presentation of a trust list*:
self-certifying JSON with a detached proof, close enough to W3C VC shapes
that a DID/VC bridge is wrapping, not migration. No DID dependencies in v1.
