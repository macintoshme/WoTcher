# 08 — Threat Model

Scope: v1 = single WoTcher per site, server-side evaluation (D009), optional
extension, no federation. Identity arrives via the site's auth middleware;
WoT only authorizes.

## Adversary ladder (scope lines)

Every serious security product puts its trust root at honest hardware
somewhere (GPG keys on laptops, SSH TOFU, device E2EE, passkey enclaves)
and does **not** pretend to survive that hardware being owned. Same line
here, stated explicitly:

| Tier | Capabilities | In/out of scope | What the design yields them |
|---|---|---|---|
| **Tier 0 — host/code owner** | Runs code on the WoTcher machine or reads its secrets — includes the **service key** sitting on disk | **OUT OF SCOPE.** They can sign valid checkpoints/verdicts, edit config, swap the binary: they *are* the service. No design can defend against this; industry posture is identical (GPG/SSH/Signal) | Nothing by design. File perms + service-key custody are hygiene that delays reaching this tier — never a trust boundary (07) |
| **Tier 1 — data-only writer** | Alters stored bytes without code execution or secrets: SQL injection, loose DB-file permissions, tampered backup restores, live file swaps — the most common real breach class | IN — **fully mitigated** | Nothing: evaluation re-verifies every signature (verify-on-read, 03/07), so hand-inserted or edited snapshots are inert (broken seal); checkpoints + retained slot history expose deletion/rollback (05) |
| **Tier 2 — malicious operator running honest code** | Legitimate authority; service behaves as designed | IN — **partially mitigated** (detect, not prevent — the CT/key-transparency model) | Can withhold, censor, or lie *locally* at their own site (they already hold config/Owner power); cannot forge any user's signature and cannot turn their lies into **verifiable** history — checkpoints/witnesses detect, and forgeries don't survive export to users' devices, governance disputes, or a future second site |

## Assets

1. Trust graph integrity (who voted whom, at what level).
2. Identity-key secrecy (the user's crown jewel — on *user* hardware, so
   Tier 0 of the server does not reach it).
3. Address-book entries not published to a given site.
4. Freshness of access decisions (re-voted-out users shouldn't ride stale
   state beyond one verdict TTL / session window).

## Adversaries & threats

| # | Adversary | Threat | Mitigation | Residual risk |
|---|---|---|---|---|
| T1 | Bot farm / alt accounts | Sybil identities flood onboarding, vouch each other — **and the sharper form (D014+D016): a Trusted insider mints their own alts** — fresh handle, one book entry + snapshot push, Trusted-rooted and vouch-capable at birth; alias variants included | Access must be **rooted** (04): a disconnected ring gets nothing, each alias variant standing or falling alone (D014); **derived-state severance** — untrust the upstream sponsor and every alt it seeded loses class at once, no enumeration needed, and the burst cannot regrow around the cut; **seasoning** (new accounts' spread delayed, default 168h); **sole-sponsor burst heuristic + auto-pause** (D018) surfaces "one node, N fresh leaves" in the mod **trust map** (D019); invite-first launch posture; `PoorJudgement` opt-out (D016) | Detection latency: an alt is live from one Trusted user's judgment until the flag or a mod catches it; auto-pause misfires on aggressive-but-legit onboarding (loud, self-expiring, mod-clearable — defaults tuned during pilot); admin alias-clustering post-v1 (OPEN-QUESTIONS #11) |
| T2 | Data-only writer (Tier 1: SQLi, DB file access, backup restore games) | Forge/tamper/delete trust snapshots via direct storage writes | Verify-on-read: evaluation counts only signature-valid snapshots/messages (03/07) — edited entries break the seal, fabrications can't sign; slot history + Merkle checkpoints expose deletion/rollback (05); clients re-push own snapshots | Withholding from *clients* (drop history the honest server should serve) → witnesses for messages; UX must distinguish "server silent" from "denied" |
| T3 | Site operator | Exfiltrate users' social graph | Wizard = per-site publish consent (04, 06) — the *permanent* privacy boundary (D009, no client-evaluated mode exists); server stores only consented edges | Cross-site correlation by the same operator (two sites, one owner); publish-minimal defaults + user-level controls |
| T4 | Moderator (solo) | Exclude anyone instantly (fail-closed by design) | Accepted: single-mod exclusion is intended behavior (04); restore needs mod majority; Owner overrules; every override is a signed visible record (audit) | A malicious mod can lock people out until other mods/Owner notice — mitigated by transparency, accepted for v1 |
| T5 | Stolen device / XSS in app | Use the logged-in profile to publish junk entries/snapshots | Non-extractable keys; every signature needs explicit UI confirmation showing subject+level (06); session tokens short-TTL bound to origin | Patient "evil maid" clicking with you; confirm dialogs show key id + level |
| T6 | Network attacker | MITM tokens / replay verdicts | TLS+HSTS; tokens bound to (key, origin), 15 min TTL; refresh-chain cap + reuse → chain revocation (02); verdicts short-exp | Compromised CA (accepted at this tier) |
| T7 | Compromised extension code | Background signing sprees | Silent signing banned (06); WoTcher rate-limits snapshot pushes and messages per key per window | Supply-chain compromise of the extension — store review, signed builds later |
| T8 | Cloud/provider | Stolen/subpoenaed backup | Argon2id(high)+AES-GCM, opaque filenames, zero metadata (03); strength enforced at set-time | Weak passwords offline-crackable — UI nags, strength meter |
| T9 | Attacker at app layer | Email squat: claim someone's handle | A handle exists only via a session grant minted from the middleware's HMAC'd verified-login assertion (07-A); recycled/stale pointers surface via snapshot history + takeover alarms (03) | Apps that assert unverified emails break the model — document loudly in middleware docs |
| T10 | Stale-state attacker | Ride old verdicts after vote/override change | Verdict `exp` ≤ 120 s; sessions re-validate on `policy_epoch` bump; latest-snapshot semantics flip state immediately | Sub-window abuse is a timing choice, visible in logs |
| T11 | DB theft (Tier 1 read-only variant) | Impersonate users / mint access | Dump = public keys + signed public snapshots/messages + hashes; no user secrets ever touch the server; handles encrypted-at-rest + HMAC-indexed; dump alone mints nothing (T2 mechanics) | Handle↔key pointer data is itself graph-adjacent — disk encryption + file perms |
| T12 | Replay (sketch's explicit worry) | Resubmit old snapshots to resurrect old edges / another site | `base_slot` CAS (05) rejects stale versions; `site` origin binding makes cross-site replay signature-invalid; `iat` window; latest-wins means "resurrect an old dictionary" is just a fresh push the issuer deliberately made | None material for v1 |
| T13 | Credential thief | Steal site login → publish snapshot under victim's handle with a fresh key → inherit reputation | Write path indifferent, detection user-side (D010/D012): **takeover alarm** on the old key's next sync (current snapshot sealed by a stranger key); "that wasn't me" files a signed report + counter-rebind/password-reset guidance; mods read snapshot history ("key changed recently", read-path only, D013); response is social (counter-rebind / mod untrust / site authn); theft is email-parity **by design** | Single-device victim = no surviving alarm — mod queries + the Phase-4 sole-sponsor burst flag (D018, which catches the thief's alts the same way it catches an insider's) are the backstop; accepted |
| T15 | Stolen mod session / mod key | Read the site's whole trust graph through the moderation map (D019 carve-out) | Every map/ancestry render is audit-logged (mod key, subject root, time); no bulk-export endpoint — scraping means paging a rendered UI; suspected key → revocation + config epoch bump | Screenshot exfiltration is unpreventable at any tier — detected via audit, not stopped; wizard publish-consent remains the volume bound on what the map can even contain |
| T14 | Site operator, honest code, bad intent (Tier 2) | Silently grant an ally access, or censor a user | Can't forge signatures (would need a user's key); config-level grants (anchors, owner swap) are *their own* legitimate powers but change `policy_epoch` → sessions re-validate; withholding/censoring detectable via checkpoints + witnesses (05); their fabrications are never verifiable outside their own site | A site is ultimately its operator's — local misbehavior by the party you can't cryptographically bind is inherent to self-hosting; detection + exit with signed snapshots is the answer |

## Explicit accepted risks (v1)

- **Tier 0 is out of scope** (host/code owner holds the service key and
  becomes the service) — deliberate, industry-standard acceptance.
- Fail-closed solo-mod exclusions (T4); removal is cheap, restoration is
  social — consistent with "continuous access is not our problem" (01).
- No cross-site transparency log (Merkle is per-site; no global audit).
- DoS of a WoTcher = its admin's availability problem; clients fail closed.
- Owner is a single point per site; threshold Owners are post-v1.

## Testing commitments (ROADMAP ties these to gates)

1. **Unforgeability suite (Tier 1):** attacker script holds full
   database-write + the server source, but **no runtime secrets (service
   key) and no code execution**, and must fail to produce any accepted
   access decision without a valid client signature (property test over
   the log + evaluation layers).
2. **Sybil simulation (disconnected):** N=1000 honest / 100 colluding
   fresh identities — colluders must get zero class (disconnected from
   roots) and zero vouch-weight; metrics reported. The *connected*
   variant (one Trusted insider seeding the ring) is test 7.
3. **Tamper-evidence:** bit-flip / drop / roll back snapshots at rest →
   seal invalid or checkpoint mismatch on client pull (05) with the loud
   UI state in 06.
4. **Replay:** resend an old snapshot version → `base_slot` CAS rejects;
   cross-site replay → origin binding rejects.
5. **Takeover indicator (T13, D010/D012/D013):** simulate credential theft
   + a new-key snapshot → accepted with **no gate or delay anywhere**; the
   old-key plugin's next sync raises the takeover alarm; "that wasn't me"
   files a report; a counter-rebind push restores the pointer; the mod
   read-path key-change query surfaces the event.
6. Fuzz the snapshot/message parser (canonical JSON edge cases, unknown
   fields, huge entry maps, duplicate keys, non-canonical encodings).
7. **Burst detection (D018, T1 connected variant):** one Trusted sponsor
   creates 12 sole-sponsored handles inside a window → heuristic fires at
   window end, flagged-sponsor alert appears, auto-pause engages with the
   `vouch_spread` status visible to the client (05); adding a second
   sponsor edge to one handle drops it (and its sole-tree) from the
   count; untrusting the sponsor severs every surviving alt in one
   evaluation; site dormant below 2 × threshold rooted accounts.
