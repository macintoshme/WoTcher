# @wotcher/protocol

The WoT wire protocol as one small, boring, deterministic package:
canonicalization, seals, schemas, slot CAS, and the trust-graph evaluator.
Both halves of the system (the WoTcher service and the WoTched extension)
speak nothing else, so what is specced here is what is tested here.

Normative spec: [`docs/05-data-model.md`](../../docs/05-data-model.md)
(wire format) and [`docs/04-trust-model.md`](../../docs/04-trust-model.md)
(evaluation). This README is a map, not the territory.

## What's inside

| Module | Job |
| --- | --- |
| `canonical.ts` | RFC 8785 canonical JSON — the bytes every seal commits to |
| `strict-json.ts` | Parser for untrusted input: duplicate keys, trailing data, control chars, unsafe ints all rejected |
| `jws.ts` | Detached Ed25519 JWS (`Ed25519`, `b64:false`, signed `kid`); no algorithm negotiation |
| `schema.ts` | zod schemas for `snapshot` / `message` — strict: unknown fields are errors |
| `verify.ts` | The one verification path: parse → schema → time window → origin → canonical bytes → seal |
| `build.ts` | The signing path: schema-checked definition in, canonical sealed artifact text out |
| `cas.ts` | Slot compare-and-swap (`base_slot` → `slot`, or `stale` / `future`) |
| `evaluate.ts` | Deterministic rooted-graph evaluation (04): class propagation, governance overrides, seasoning gate, revocations |
| `keys.ts` | Ed25519 keypairs; key ids are bech32 `wot1…` |
| `normalize.ts` | Handle equality (D014): casefold + IDN only — no dot/plus folding |

## Quick start

```ts
import { generateKey, signArtifact, verifySnapshot, evaluateGraph } from '@wotcher/protocol';

const key = generateKey();
const raw = signArtifact(
  { v: 1, type: 'snapshot', site: 'https://wot.example.net',
    base_slot: 0, published_at: 1735372800,
    entries: { 'someone@example.com': { level: 'trusted' } } },
  key
);

const { artifact, signer } = verifySnapshot(raw, {
  now: 1735372801,
  origin: 'https://wot.example.net', // site binding (05)
});
```

Verification **never trusts stored bytes** (03's mailbox rule): re-verify at
every use, then hand the current, valid snapshot to `evaluateGraph`.

## CLI

```
wotproto keygen                          # new identity key
wotproto sign def.json --key <hex>       # seal an artifact definition
wotproto verify artifact.json            # verify one artifact (exit 0/1)
wotproto verify-vectors test-vectors/    # conformance run over the suite
```

## Test vectors

`test-vectors/` holds committed JSON fixtures (`npm run vectors:gen`
regenerates them; keys are derived from public "TEST ONLY" seeds). They are
the conformance contract between implementations: valid artifacts, broken
seals, unknown fields, duplicate keys, bad alg, wrong origin, stale/future
timestamps, oversized payloads, and every governance/seasoning rule in 04.

`npm test` runs unit + property tests (fast-check) and the CLI gate: the
`sign` and `verify` code paths must agree on the same bytes.

## Design rules this package enforces

- One canonical encoding; verification commits to canonical bytes, so any
  RFC 8785-equivalent transport text verifies identically.
- Strict schemas: an unknown field is a rejection, never a surprise.
- Structured reject codes (`parse`, `limits`, `schema`, `time-window`,
  `origin-mismatch`, `jws`, `revoked`) — machine-readable from day one.
- The evaluator is pure: no clock, no I/O, order-independent, and it throws
  rather than silently absorbing contradictory input.
