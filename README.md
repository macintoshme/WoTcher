# WoTcher

A self-hosted trust service that answers the question bot gates can't:
**not "are you human?" but "does anyone here vouch for you?"**

You install it next to a community site (a forum, a tool, a members' area).
Its middleware runs *after* your existing authentication: a user logs in
however they always have — OIDC, email challenge, passkeys — and WoTcher
decides allow/deny based on a signed web of trust rooted at the site's
Owner and Moderators.

## Why not just use a captcha?

Captcha widgets and invisible bot-detection gates all answer "is this a
human right now?" — a question whose answer can be **rented**. Fraud farms
employ real people to solve challenges; browser cloaks pass "trustworthy
visitor" checks at scale; device-attestation says "this is a real iPhone,"
which is true of every bot farm full of real iPhones. Every countermeasure
adds friction for legitimate users while the supply of cheap human solvers
stays flat. It is an arms race with a structural disadvantage: defense
gets more expensive, attack stays cheap.

Reputation gates the other way. "Someone you know vouched for you" cannot
be rented — it has to be *earned and maintained by a specific person who
risks their own standing on it*. Behaving badly gets expensive exactly the
way it does in a real club: not through detection, but because access runs
through relationships.

And unlike a captcha, the answer doesn't evaporate at the page boundary.
You get a durable, governed community graph: graduated trust levels,
moderator override votes, and vouching that is signed, attributable, and
tamper-evident.

## What it is / what it is not

- ✅ One container, one config file; a middleware library plus a verdict
  API your app calls after authn.
- ✅ **Users never need the browser plugin to get in.** Keyless users are
  full participants; the optional [WoTched] extension is how people
  *vouch*. Login is untouched.
- ✅ The server cannot forge trust. Every stored statement is signed by a
  user's key and re-verified at decision time; a stolen database yields
  zero forgeable access, and deletions are detectable. (The threat model
  says out loud what we do *not* defend against.)
- ❌ Not an auth provider — it plugs in *behind* OIDC/SAML/passkeys.
- ❌ Not crypto-economic. No tokens, no staking. Reputation costs social
  effort, not money.
- ❌ Not anonymous, and not federation (yet). Per-site trust, durable
  pseudonyms.

## Status

Design frozen (decision log D001–D017 in [`docs/OPEN-QUESTIONS.md`]);
implementation begins with Phase 0 (wire format + test vectors). Read the
plan: start at [`docs/README.md`](docs/README.md), skim
[`docs/01-vision.md`](docs/01-vision.md), skip nothing in
[`docs/08-threat-model.md`](docs/08-threat-model.md) if you're evaluating
security.

| Doc | What it covers |
|---|---|
| [`docs/README.md`](docs/README.md) | Index + core design stance |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Build phases and gates |
| `docs/02..05` | Architecture, identity/keys, trust model, wire format |
| `docs/06..07` | Extension, service |
| `docs/08-threat-model.md` | Adversary ladder, mitigations, accepted risks |

## The other half

[WoTched] — the optional browser extension holding a user's encrypted
address book and signing each sync with a non-extractable key.

## License

Apache-2.0

[WoTched]: https://github.com/macintoshme/WoTched
