# AGENTS.md — WoTcher (trust service)

The self-hosted server half of a GPG-inspired Web of Trust. Two interfaces:

1. Extension API — receives whole signed trust snapshots and messages
   (reports, revocations) from WoTched clients, verified against client
   public keys.
2. Authorization middleware + verdict endpoint — given an identity from the
   app's authentication middleware, decides allow/deny so the app can gate
   access.

Planning docs live in this repo under `docs/` (index: `docs/README.md`). Key
docs: `04-trust-model.md`, `05-data-model.md`, `07-wotcher-service.md`,
`08-threat-model.md`.

## Publishing hygiene (for every contributor and every agent)

1. Never commit a real name, personal email, phone, org, handle, or machine
   username anywhere: commit messages, comments, config samples, fixtures,
   README examples.
2. No absolute home paths in committed files; use `~/…` or neutral paths like
   `/var/lib/wotcher/`.
3. Test identities must be fake: `someone@example.com`,
   `https://wot.example.net`, TEST-ONLY keys.
4. Never commit real signing keys, databases, backups, or `.env` files.
5. Before committing:
   `git diff --cached | grep -inE '/home/|/Users/|@gmail|@outlook|@icloud'`
   and abort if anything matches.

## Personal identity stays local

The primary author's git author/committer identity is deliberately **not**
stored in this tracked file. It lives in `AGENTS.local.md`, which OpenCode
loads via `instructions` in `opencode.json` and git ignores via
`.git/info/exclude`. Contributors: set whatever identity you want per-repo
(`git config user.name …` / `git config user.email …`), optionally in your
own `AGENTS.local.md`.

## Engineering rules

- The server NEVER trusts unsigned input. Every stored artifact is a
  client signature the server cannot forge, kept in immutable per-handle
  slot history behind Merkle checkpoints; the server must remain fully
  compromisable without forging trust (see `docs/08-threat-model.md`).
- Reject malformed/unsigned/stale-slot artifacts with structured errors;
  log decisions with identity key fingerprints, never raw handles/emails.
- Config defines Owner/Moderator by **public key fingerprint**, never by
  email or username.
- Crypto: Ed25519 + RFC 8785 canonical JSON + JCS hashes only. No custom
  serialization, no homemade MACs.
