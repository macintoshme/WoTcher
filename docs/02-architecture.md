# 02 — Architecture

## Components

```
+---------------------+      signed snapshots           +----------------------+
|      WoTched        |  ---------------------------->  |       WoTcher        |
| browser extension   |  <----------------------------  |  trust service       |
| - identity keypair  |   signed state / verdicts /     |  - append-only log   |
| - address book      |   session tokens                |  - Merkle root       |
| - site inventory    |                                 |  - service key       |
| - join wizard       |                                 |  - config (Owner,    |
+---------------------+                                 |    Moderators, ...)  |
        |                                               +----------+-----------+
        | discovered via /.well-known/wotcher,                      |
        | session token attached on same origin                     | verdict
        v                                                           v
+---------------------------------------------------------------+
|                        the app (e.g. a forum)                 |
|  request -> [authn middleware: OIDC etc.] -> [WoT middleware] -> app
+---------------------------------------------------------------+
```

- **WoTched** — optional client. Holds the identity key (WebCrypto,
  non-extractable), the address book (global votes + per-site overlays), the
  site inventory, and the UI (wizard, reports, notifications).
- **WoTcher** — the service. Accepts client-signed snapshots and messages
  over the extension API, keeps immutable version history behind
  tamper-evident checkpoints, and answers verdict queries for the
  middleware. Details in 07.
- **WoT middleware** — a library the app installs after its authentication
  middleware. It takes the identity the authn middleware produced (an
  email), asks the WoTcher, and allows or denies.

## Request flow (the core loop, per the agreed model)

1. **Authentication middleware (existing)** — OIDC, email challenge,
   passkeys. On success the request carries an identity (email). No plugin
   required at this step, or the next one.
2. **WoT middleware (new)** — passes the email to the WoTcher:
   `verdict(email) → allow/deny + level`. The WoTcher evaluates from the
   published snapshots at that site (04): an entry counts **only if its
   snapshot's seal verifies**. The subject needs no key at all — edges are
   entries in *other people's* snapshots addressed to the email; a
   plugin-less user is a first-class node in the graph.
3. **Decision** — allow, or deny (403 with a "how to get vouched for" page).
   Keyless users are full participants in the access path; they simply
   cannot vouch (no key to sign with).
4. **Token handoff (extension present, both middlewares passed)** — the
   middleware calls `POST /session` on its WoTcher; the WoTcher mints a
   session grant for the verified identity and hands it to WoTched
   (same-origin content-script postMessage). WoTched exchanges it for a
   session token (`chrome.storage.session`) used to call the WoTcher's
   public extension API as an authenticated, logged-in, trusted user.
   Minting a grant for handle E *is* the verified-login assertion (HMAC'd
   middleware↔WoTcher, 07): the only path by which the WoTcher ever
   learns a handle.
   Rationale: the token's job is to keep the write API off the open
   internet (anti-Sybil writes); it is deliberately NOT an access
   credential for the app — access is re-decided by the middleware.
   Rotation: short TTL (~15 min), capped refresh chain (e.g. 7 refreshes /
   24 h), reuse → chain revocation → forces re-login (refresh-token
   semantics; spec in 07).

## Three pieces (never interchangeable)

| | Snapshot seal | Session token | The pointer |
|---|---|---|---|
| Is | the DKIM-style seal over a handle's whole published dictionary — *who said what, forever*, verifiable by anyone | "logged-in, vouched user at this origin, right now" | "handle E currently speaks for key K at this site" |
| Made by | the user's identity key | the WoTcher, after both middlewares pass | **nobody** — derived: the signer of E's latest accepted snapshot |
| Checked by | the WoTcher at ingest (invalid = rejected, like DKIM verification at delivery) and the client on every pull (audit) | the extension API on write calls | the client on every sync: signer isn't my key → takeover alarm (03) |
| Email analogy | the DKIM signature | the SMTP login | the DNS TXT record publishing the key |

Logging into a mail server (session) lets you send mail with a forged
`From:` header (unsealed content); DKIM's DNS pointer tells the receiver
whose seal to check. The rebind attack (08 T13) hits the **pointer**; it
cannot touch the **seal**, and it earns the **session** honestly — which
is why the response is social, not cryptographic (D012). **The server
obeys the pointer; it does not police it.**

## Identity ↔ key binding (emergent, not a record)

There is no `bind` record type (D011). A snapshot that arrives over a
session token minted from a middleware-verified login **is** the bind: the
handle comes from the token, the key from the seal, and the handle's
pointer is whoever sealed the latest accepted snapshot.

- **A new key sealing an already-bound handle is an indicator event, not
  a gate** (08 T13, D010/D013): the write path is indifferent; loud
  *takeover alarm* on the old key's next sync; a read-path "key changed
  recently" query in mod views. Credential theft is email-parity by
  design; honest rotation is free of ceremony (03).
- Votes addressed to emails that have never published a snapshot are
  perfectly legal (you trust a contact who hasn't installed the plugin);
  they are entries pointing at a handle — first-class in the graph — and
  gain a pointer the day that handle first publishes.

## Plugin invariants (what WoTched is never allowed to become)

1. **Login never engages the plugin.** OAuth/email challenge → WoT
   middleware → verdict by email. The plugin's existence is invisible to
   every step of authentication and authorization.
2. **Plugin participation is purely opportunistic.** On a first login with
   the plugin present, the middleware asks the WoTcher to mint a grant to
   the plugin on the page (same-origin side channel); WoTched exchanges it
   for a token and publishes its first snapshot — which is also the bind
   (D011). No plugin → no token, no snapshot, login unaffected.
3. **The token may go unused, or the plugin be uninstalled, and login and
   access are byte-for-byte identical.** The token is a write-capability
   for the plugin's API (proof of a logged-in, reputation-passing human),
   never an access credential. It lives in `chrome.storage.session` —
   unreadable by page JS and other origins, cleared on browser restart;
   deliberately not localStorage. Expiry costs only syncing; the next
   successful login mints a fresh one silently.
4. **The plugin has no modes.** One connection model, one public extension
   API: publish my signed snapshots and messages; receive-and-audit (own
   current snapshot + history, checkpoints — never "the graph"). It never
   evaluates access: the WoTcher, and only the WoTcher, computes and signs
   verdicts (D009).
5. **The inventory is global; the publish set is per-site.** A site
   receives exactly the rows the user checked "share with this site" in
   that site's wizard; the snapshot a site receives *is* its publish set,
   sealed as one object (D011). Toggling a row edits the dictionary; the
   next snapshot push carries the change. The site never sees anything
   outside its publish set.

## Evaluation is always server-side (one mode, by decision)

The WoTcher evaluates access server-side from signature-verified published
snapshots; **there is no client-side evaluation in any version** (D009). The
evidence for a user's access lives on the *site*, addressed to the user's
email — which makes authentication itself the recovery path: new computer,
wiped browser, no backup, she logs in and gets in, even keyless.
Client-evaluated designs (votes carried in the user's extension, proofs
presented to the site) were considered and rejected: they equate losing
the browser with losing access, require the plugin at evaluation time
(killing the keyless path), and need zero-knowledge machinery to keep the
graph private. The permanent privacy mechanism is therefore **consent**:
the join wizard (06) publish set is the boundary — sites hold only what
users chose to share, share-nothing by default, publish-minimal fields.
There is no "better privacy mode" coming.

## Protocol surface (summary)

| Direction | Purpose | Auth |
|---|---|---|
| ext → WoTcher | GET own snapshot + slot + checkpoint (audit); GET history | session token |
| ext → WoTcher | PUT full snapshot (`base_slot` CAS); POST messages (report, revocation) | session token + snapshot seal |
| ext ↔ app | session grant handoff | same-origin content script |
| middleware → WoTcher | verdict query; session grant mint (= the verified-login assertion) | service secret (HMAC) |
| app admin → WoTcher | governance read, invites | service secret / Owner sig |

Wire formats: 05. Threat rationale: 08.
