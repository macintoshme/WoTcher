# 01 — Vision

## Problem

Sites that want real users (forums, communities, paid tools, comment sections)
have two bad options: open access, which drowns them in bots, LLM crawlers,
and agents; or friction walls (captchas, phone verification), which punish
legitimate users and are themselves beaten by fraud farms. Both models try to
answer "are you human?" — the wrong question. The right question is the one a
small club already answers implicitly: **"does anyone here vouch for you?"**

## Idea

A GPG-style web of trust, run as a self-hosted service. Each participating
site runs a **WoTcher** (the trust service). Users keep trust votes in the
**WoTched** browser extension and sync them, signed, to the sites they
choose. A request reaching the app's normal authentication middleware is
checked a second time against the WoTcher: vouched-for, or not in.

Bad actors are kept out the way society keeps out troublemakers — not by
detection, but because behaving badly is expensive when your access depends
on relationships you had to build and maintain.

## Identity division of labor (agreed stance)

- **Identity is inherited, not provided.** The site's existing auth
  middleware (OAuth, email challenge, whatever) authenticates users and
  produces an email. The plugin is never required to *reach* the site.
- **Reputation is keyed by email.** Address-book entries are emails that
  match other users' OAuth identities. The extension stores them and
  publishes them to each site's WoTcher — as whole signed snapshots
  (D011, 05), sealed by the user's private key, only the rows that user
  shared with that site.
- **The key is what makes the server non-authoritative.** Every stored vote
  is a client signature the WoTcher cannot forge, and the access decision
  verifies signatures rather than trusting an editable table (03, 05).

## Goals

1. **Socially-derived access control.** Access is a function of signed
   trust votes, evaluated from the graph rooted at Owner/Moderators (04).
2. **The server cannot forge or silently delete trust.** Trust records are
   user signatures the server cannot manufacture: a stolen or tampered
   database (08 Tier 1) yields zero forgeable trust, and deletions are
   detectable by clients via signed checkpoints. A malicious operator's
   local misbehavior is detected, not prevented (08 Tier 2); host-level
   attackers are explicitly out of scope (08 Tier 0).
3. **Multi-device without a central authority.** Same identity on several
   machines with the same key, via encrypted backup import (pairing later).
4. **Optional extension.** Browsing gated sites works keyless; the
   extension is required to vote on reputation or vouch.
5. **Self-hostable in one command.** One container, one config file, one
   middleware line.
6. **Graduated trust with accountable overrides.** Five levels (Untrusted,
   PoorJudgement, Trusted, Moderator, Owner); only Trusted+ can vouch;
   Moderators override by vote (04).

## Non-goals

- **Not anonymous.** Pseudonymous toward sites, but identities are durable
  and linkable — that is the point. Anonymous credentials are out of scope.
- **Not a general PKI / CA.** No hierarchy of root signers; trust is only
  what users and the Owner say it is.
- **Not an authentication provider.** OIDC/SAML/passkeys authenticate; WoT
  authorizes after. We plug in *behind* existing authn.
- **No continuous-access guarantee.** If access is removed (sponsor votes
  "no", mod override), it is removed. Nothing structures getting it back
  except humans messaging each other and rebuilding trust until an existing
  user vouches, or the votes flip. Accept this; do not design appeals
  machinery around it.
- **No federation.** Votes are user-set in the extension and published per
  site. Sites do not sync graphs with each other (post-v1 at the earliest).
- **Not crypto-economic.** No tokens, no staking. "Reputation has cost"
  means social cost, not transactional cost.

## Why now (positioning)

- 2025-2026 made bot/agent/scraper traffic a first-class problem for every
  community site; captcha-style gates are arms races people are losing.
- GPG's web of trust proved the *data model* decades ago but never solved
  deployment UX (key management, discovery). WebCrypto non-extractable keys
  and browser extensions finally make "generate key, never see it" trivial.
- Prior art we borrow from: GPG/PGP keysigning (trust semantics), Keybase
  (social-identity binding, centralization we want to avoid), Certificate
  Transparency (append-only signed log we can detect tampering in),
  OAuth2/OIDC (token exchange and refresh-rotation mechanics),
  SSH principal-based access (config-level Owner/Moderator roles).

## Success criteria (v1)

- A community of ~50 real users on one WoTcher, onboarded in <10 minutes.
- Stealing the WoTcher DB yields zero forgeable trust (proven by test suite:
  a full DB copy + server code cannot produce an accepted access decision
  without valid client signatures).
- A cloned extension on a second machine, from password backup alone, keeps
  the same identity and full vote history.
- A Sybil ring of 20 fresh identities gets zero access (ring stays
  disconnected from the Owner root; simulation, see 08).
