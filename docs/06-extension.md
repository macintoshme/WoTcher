# 06 — WoTched (browser extension)

Manifest V3, TypeScript. It holds the identity key (03), the address book,
the site inventory, and the only UI in the system.

## Responsibilities

1. **Key custody** — WebCrypto non-extractable identity key; encrypted
   backup/restore; import on second machines (03). Device keys are post-v1.
2. **Discovery** — detect WoT-enabled sites. On page load, fetch
   `/.well-known/wotcher` (same-origin, credentialed) from the site itself,
   not from a registry; the file names the WoTcher origin + policy digest.
   Success → add origin to the site inventory with state `found`.
   MV3 note: use `declarativeNetRequest`/`webRequest` (permission-dependent)
   or a content-script probe to learn origins, and keep the inventory
   diff-checked so a site swapping its WoTcher origin is surfaced in UI.
3. **Publishing (the bind is emergent)** — after a normal login with the
   plugin present, WoTched exchanges the session grant and publishes its
   first snapshot; that publish *is* the bind (D011, 02/03). Per-site
   opt-in, default off; the wizard *names* the site and states exactly
   which entries will be stored there.
4. **Session token handling** — receive the grant minted after both
   middlewares succeed (02), hold tokens in `chrome.storage.session`, use
   them for authenticated calls to that site's public extension API, drop
   on logout/expiry.
5. **Address book + wizard** — global contacts; per-site overlays via the
   join wizard table (04). Contact row: name/handle, global level, per-site
   level with default `inherit global` (default label for new
   relationships: `Trusted`, with the D016 note below the picker — "if
   you don't trust this person to provide trust to others, set them to
   PoorJudgement"). **Publishing to a site is a separate action from
   editing:** the site learns an entry only if "share with this site" is
   checked. Also hosts the trust-health screens (Phase 4, ROADMAP):
   the new-relationship note (D016, above), and the
   **sole-sponsor warning** when the user has exactly one trust link
   supporting their access at that site.
6. **Vouch / vote / report** — user-initiated, explicit confirmation dialogs
   showing exactly what changes ("You are voting someone@example.com as
   Trusted at example.net. It ships in your next snapshot to that site and
   becomes permanent history."). Every book edit gets its own
   confirmation; the whole-dictionary seal at push time is mechanical,
   not an approval. Two governance affordances (04 — mod votes *are*
   snapshot entries): recording a vote against a subject **not in the
   mod's book** creates an explicit **governance-only entry** (the vote
   must never stall for lack of a contact row; the UI labels it as such),
   and **deleting a contact warns** that removal drops the entry from the
   next snapshot — which silently erases a mod's standing vote and can
   re-admit the person they excluded.
7. **Sync (CAS) & audit** — every sync is a compare-and-swap round-trip
   (05): pull the current snapshot + slot + checkpoint; while there,
   verify the seal (broken seal or checkpoint mismatch → **tamper alarm**)
   and check the signer (a key you do not hold → **takeover alarm**, 03);
   merge any local edits into the current dictionary and push against the
   fetched slot; `409` → re-merge and retry (the two-offline-laptops
   rule). *Every sync is an audit* — these warnings fire during ordinary
   use by construction. Read the `vouch_spread` status riding the
   response (05, D018) and surface it: `seasoning` → "your vouch goes
   live ~DATE"; `paused` → "spread paused pending moderator review —
   auto-expires DATE, moderators can clear it early." An automatic
   penalty the user cannot see does not exist in this system.
8. **Notifications** — takeover alarm: another key now seals your handle
   at a site (03 D010/D012 — loud; "that wasn't me" files a signed report
   and shows counter-rebind + password-reset guidance; one-click key
   revocation appears only in the key-compromise case); tamper alarm
   (seal or checkpoint mismatch); moderator override filed against you;
   vouch-spread paused (D018 — countdown + "moderators can clear early");
   policy epoch changed. Ordinary address-book votes on you are *not*
   notified — sponsors' entries surface in governance views, not pings.
9. **Reports** (the co-conspirator's idea, scoped) — free text + optional
   image/link evidence, hash-referenced encrypted blobs, links never
   fetched by the server (04, 08). Visible to Mods/Owner/accused only. The
   UI labels reports *signed and attributed*: anonymous denunciation is the
   attack we're blocking.

## Storage model

| Store | Contents | Notes |
|---|---|---|
| `chrome.storage.local` | inventory, prefs, display names, non-secret identity metadata | never raw handles in cleartext where avoidable (index by key id, cache handles) |
| IndexedDB | address book: contacts, per-site overlays, last-published snapshot per site + its slot (the CAS base), received checkpoints | encrypted-at-rest where platform allows; the *seals* are the integrity anchor |
| `chrome.storage.session` | WoTcher session tokens, nonces | cleared on browser restart |

No server ever receives the full book — only entries explicitly shared per
site. Backup files (03) are the only portable form and are encrypted before
hitting disk (Argon2id + AES-GCM). The backup nag is load-bearing, not
cosmetic: auth recovers a user's *access* (server-side evidence, D009),
but only a backup recovers their *voucher role* — book and key. Losing
browser and backup together means starting over as a vouching party (04).

## Platforms

Chrome/Chromium (MV3 service worker) and Firefox ESR 140+ (MV3 event page;
same `chrome.*` surface, no polyfill — D023). One platform caveat worth
naming: Firefox's *optional* add-on sync replicates `chrome.storage.local`
between a user's installs. Everything that store holds is inventory, prefs,
and pseudonymous metadata (table above); the vault is IndexedDB with
non-extractable keys, backups are the only portable form, and session
tokens clear on restart — so a user who turns add-on sync on leaks nothing
through WoTched. We neither rely on nor promise sync. Safari and mobile
remain post-MVP (D023).

## UI surfaces (v1)

- Popup: current site's WoT status, my level, quick "request vouch."
- Page: address book (global), per-site tabs, join wizard on first visit to
  a new WoTcher, governance views (overrides against me; mod vote cast;
  moderator **trust map** + flagged-sponsor list + ancestry view,
  mod/Owner-only and audited — 07, D019), backup/restore, snapshot history
  per site (audit view).
- Settings: identity fingerprint + QR, notification prefs, publish defaults,
  cloud sync config (v1: manual export/import + WebDAV; providers post-v1).

## Deliberate non-features (v1)

- No silent background signing (08 T7).
- No password autofill / credential features — not this extension's job;
  mixing those makes it a honeypot.
- No telemetry. If we ever phone home, it's opt-in and unlinkable.
