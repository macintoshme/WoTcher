# 03 — Identity and Keys

**Status: normative.** Changes here are protocol changes.

## The model (agreed)

Identity for **access** is inherited from the site's auth middleware — the
email OAuth just verified. The plugin is never required to reach a site.

Identity for **reputation** is email-keyed: address-book entries are emails
that match the OAuth identities of people logging in. Trust is synced to
each site's WoTcher as **whole signed snapshots** (D011): the published
view of your book for that site — one dictionary of entries — sealed **as
one object** by an identity key generated on first use (WebCrypto,
non-extractable) and re-pushed when it changes. Think DKIM: the seal
covers the whole message, not each header; the site verifies the seal
before counting a single entry. There are no per-entry signatures and no
per-key chains — "which key signed this entry?" is a question nobody needs
answered (05).

## Why the seal still gates the decision (the one non-negotiable)

The client's sync audit ("the current snapshot is signed by a key I don't
hold" / "my snapshot came back seal-broken") catches tampering with what
you published and takeover of your handle. It does **not** catch snapshots
the server *invents*: a version nobody ever submitted, that no client ever
sees (clients pull their own snapshot, not the whole DB — that would leak
everyone's social graph). So:

> The WoTcher's access decision must be computed **only from artifacts
> whose signatures verify**, never from a mutable email→trust table. The
> database is a mailbox of signed statements; deleting or rolling back is
> the worst the operator can do, and it is detectable (05).

With that rule, email-as-reputation-key costs nothing in security: a
malicious operator can neither mint ("Owner trusts attacker") nor edit
(Trusted→Untrusted) entries, because editing any entry inside any snapshot
breaks its seal, and forging one requires the issuer's key.

Note the division of labor (D010): the **seal enforces *who said what*** —
cheap, invisible, load-bearing. The **key-change alarm flags *who is
speaking today*** — indicator only, human-sortable. The alarm cannot catch
a forged snapshot, because the seal already does; and the seal cannot
catch a *legitimately signed* snapshot from a stranger key holding stolen
credentials — that is the alarm's and the community's job. Neither
substitutes for the other (02 "Three pieces").

Reviewer question kept on record — *"the Owner could just vote for anyone
anyway, so what does a fabricated snapshot add?"* Three answers:

1. The client audit is a watchdog, not the decision input: verdicts are
   computed from the database itself (that is what makes keyless access
   work), so a fabricated snapshot that is never served to any client still
   flips verdicts — the unaudited row is the dangerous one.
2. The rule does not constrain the Owner (they are root; a real Owner key
   can already grant anyone — accepted, 08). It constrains **data-only**
   attackers: whoever can alter stored snapshots without running the
   service or holding its secrets — SQL injection, loose DB-file
   permissions, tampered backup restores (08 Tier 1, the most common real
   breach class). Without signature-checking they hold the Owner's voice;
   with it, a mailbox. The attacker who owns the host outright (08 Tier 0)
   is out of scope: they hold the service key and can sign valid
   checkpoints themselves — they *are* the service, and no WoT design
   defends against that (nor does GPG's, SSH's, or Signal's).
3. Fabrication also bans and frames: one fake entry inside a "snapshot"
   claiming `sub: attacker, from: mod` removes anyone instantly
   (fail-closed) and damages the mod's name — real entries are
   attributable to keys, fabrications counterfeit other people's speech.

(The objection would only hold if the server were a mere relay that never
decides — it isn't: verdicts are computed from the database, server-side,
in every version (D009).)

## Key model (kept deliberately small)

| Key | Lives in | Purpose | Notes |
|---|---|---|---|
| **Identity key** (Ed25519) | WoTched, non-extractable; backup only as encrypted blob | Seals snapshots and messages (reports, revocations) | One per identity; shared across a user's machines via backup import |
| **Service key** (Ed25519) | One WoTcher instance | Signs checkpoints, verdicts, session tokens, invites | Per-instance |
| **Owner / Moderator** | WoTcher config, by fingerprint | Governance authority (04) | Config-managed roles |

- **Device keys are post-v1.** The identity key signs everything in v1.
  The mitigations that matter are non-extractability + explicit-confirm
  signing (06). Revisit device keys (GPG-subkey style) if key-rotation
  pain shows up.
- **Rotation is cheap in this model:** publish a `revocation` for the old
  key (optional — only meaningful for compromise) and push a snapshot
  sealed by the new key at next login; the pointer follows the latest
  snapshot's signer. No ceremony (D010/D012).
- Owner/Moderator are **roles attached to keys in config**, not values in
  the extension UI (sketch requirement).

## Key ceremony (user experience)

1. Install WoTched → keypair generated locally. User sees a fingerprint
   (QR + short human-readable form) and the backup nag (below). Nothing
   else.
2. Visit a WoT-enabled site, log in normally. First time the plugin is
   present, the session grant mints and WoTched publishes its **first
   snapshot** (05). That publish *is* the bind (D011): the handle comes
   from the token, the key from the seal. The experience says "you are
   someone@example.com" — users never paste hex.
3. Backups: the extension nags until one exists, because losing the key =
   losing the address book and the ability to keep vouching (not access —
   that is keyless, D009).

## Key change (threat T13 — indicator only; server indifferent; D010/D012/D013)

Snapshot-on-login means a thief of someone's site credentials could log in
with their own fresh plugin key and publish a snapshot under the victim's
handle. Two rules govern this, and both are deliberate:

**The server's write path is indifferent.** A snapshot that arrives over a
valid session token, well-formed, sealed by a key — new to this handle or
not — is just another accepted artifact. Last valid write wins; no gate, no
ceremony, no config knob. The server cannot distinguish "grandma's new
laptop" from "a thief with grandma's password" — the inputs are
byte-for-byte identical — so any gate could only ever punish grandma.
(What this replaces: the earlier challenge-window design locked
just-reinstalled users out while their plugin-less spouse walked in.
Perverse, and gone.)

**Detection is user-side, on an ordinary sync.** The signal is the
**pointer moving**: WoTched pulls the handle's current snapshot (the
mandatory pre-push GET, 05) and finds it sealed by a key it does not hold
— "this site now believes someone else speaks for me" — or finds
dictionary entries it never wrote. That is a *takeover alarm*, distinct in
UI from a *tamper alarm* (seal broken on my own history): different event,
different words, different remedy.

When the user says **"that wasn't me,"** WoTched (D012):

- files a signed **report** to the site's moderators (the mechanism
  already exists, zero new machinery), and
- shows the recovery path: log in from your real browser and publish your
  own snapshot (counter-rebind — last valid write wins, the same mechanic
  the attack rode), and reset the site password.

One-click **key revocation** stays for the *key-compromise* case only,
where it is the correct move: your key leaked, revoke it, your snapshots
stop counting. Revoking on a *takeover* would self-harm — the attacker
rides the new key, not yours.

**The response is social, all the way down (D012).** Counter-rebind; a
moderator voting `untrusted` on the handle (snapshot history makes a fresh
key on an established, well-reputed handle a glaring line — fail-closed,
immediate); the site's own password reset / lockout. Cryptographic
identity enforcement is explicitly **out of scope** — the goal is not to
bind bodies to keys, it is a community that can react by untrusting.

Accepted, stated plainly: **credential theft is email-parity.** Whoever
can log in as you *is* you, until humans notice — exactly as it is for
email. If the victim's only device was the one that got phished, no
client-side alarm ever fires; the backstop is the moderator's read-path
query "handles whose key changed recently" (mild, D013 — read-path only,
never a gate) and the Phase-4 sole-sponsor burst flag (D018), which
catches a thief's alts exactly as it catches an insider's.

## Multi-device (the sketch's "link two clients easily")

- **Backup import (v1).** Export blob:
  `Argon2id(password) → AES-GCM → { identity key, address book }`. Import
  on machine B = decrypt; B's snapshots carry the identical seal because
  it's the same key. Publishing continues from the server's current slot —
  the CAS protocol (05) is what keeps two machines coherent: whoever
  pushes against a stale slot gets `409`, re-merges (a trivial dictionary
  diff of one's own edits), and retries.
- **Direct pairing (post-v1).** QR/X25519 relayed transfer, no password in
  the path; payload E2E encrypted + MAC'd so the relay is untrusted.

## Backup and sync

- **Local-first:** the encrypted export file is the primitive; WebDAV is
  the first adapter; Google Drive/OneDrive/iCloud/Nextcloud/ownCloud follow
  as thin wrappers. Clouds sync **only opaque ciphertext blobs** with random
  vault ids — zero metadata. The WoTcher never sees vaults.
- **Distinguish in the UI:** cloud *backup* (encrypted blob) ≠ *snapshot
  publishing* (the consent-filtered dictionary the user chose to share with
  a site). Two different things, two different trust models. Publishing
  itself is the CAS push (05).

## Loss, revocation, recycling

- **Lost key, no backup:** access unaffected (keyless verdicts, D009). As
  a voucher: the old snapshots remain the handle's current voice until
  replaced — they are sealed words nobody can edit; that is harmless by
  design. The moment the user's new key publishes a fresh snapshot it
  replaces the voice wholesale (fresh empty book → old vouches vanish on
  push). Reputation as a *subject* (entries others address to the handle)
  is untouched throughout.
- **Compromise:** publish a `revocation` message (05); every snapshot
  signed by that key stops counting on sight.
- **Handle recycling / email loss:** whoever last published validly speaks
  for the handle; stale or hijacked pointers surface through the same
  indicators above — indicator-grade, per D010.
