import { canonicalize, normalizeHandle, verifyVerdict, VerifyError, type Verdict } from '@wotcher/protocol';
import { createHmac, randomBytes } from 'node:crypto';
import { renderDenyPage } from './denypage.js';

/**
 * wotGuard — the WoT middleware (02/07). It sits BEHIND the app's authn
 * middleware: it never authenticates, it only asks "does the Web of Trust
 * at this site allow this verified handle?" and answers with the WoTcher's
 * signed verdict — verified locally before anything is trusted (07: the
 * guard trusts seals, not servers).
 *
 * Fail-closed (08: unforgeability over availability): a WoTcher that is
 * down or answers with junk yields a 503, never a bypass.
 */

export interface Identity {
  /** the VERIFIED email/handle — the only attribute that may become one (08 T9) */
  handle: string;
  /** the app's authn middleware must assert this; false is refused loudly */
  emailVerified: boolean;
  /** optional D021: invite code the visitor arrived with (from the invite link) */
  inviteCode?: string;
}

export interface WotGuardOptions {
  /** WoTcher base URL (typically the site's own origin, where it is hosted) */
  woTcher: string;
  /** this site's bare https origin — verdict audience (05) */
  origin: string;
  /** API B service token: hex of the shared secret */
  serviceToken: string;
  /** grant HMAC secret: hex of the shared secret (07-A) */
  grantSecret: string;
  /** pull the principal the app's authn middleware produced */
  identity: (req: Request) => Identity | null | Promise<Identity | null>;
  /** session-grant lifetime for the extension handoff, seconds (default 60) */
  grantTtl?: number;
  fetchImpl?: typeof fetch;
  now?: () => number; // unix seconds
}

export type Decision =
  | { kind: 'allow'; identity: Identity; verdict: Verdict }
  | { kind: 'no-identity'; status: 401 }
  | { kind: 'unverified'; identity: Identity; status: 403 } // app misconfig: T9 guard
  | { kind: 'deny'; identity: Identity; verdict: Verdict; status: 403 }
  | { kind: 'unavailable'; status: 503; reason: string };

export interface GrantResponse {
  grant: string; // opaque HMAC'd payload.signature — for extension handoff
  expires_in: number;
}

function hmacHex(secret: Buffer, data: string): string {
  return createHmac('sha256', secret).update(data).digest('base64url');
}

/** Grant wire form identical to the WoTcher's sessions module (07-A). */
function encodeGrant(payload: Record<string, unknown>, secret: Buffer): string {
  const body = Buffer.from(canonicalize(payload)!, 'utf8').toString('base64url');
  return `${body}.${hmacHex(secret, body)}`;
}

export class WotGuard {
  private readonly opts: Required<Pick<WotGuardOptions, 'grantTtl'>> & WotGuardOptions;
  private readonly cache = new Map<string, { verdict: Verdict; expiresAt: number }>();
  private lastEpoch: number | null = null;
  private serviceKeyId: string | null = null;
  private readonly now: () => number;

  constructor(options: WotGuardOptions) {
    this.opts = { grantTtl: 60, ...options };
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
    Buffer.from(options.serviceToken, 'hex'); // fail fast on malformed secrets
    Buffer.from(options.grantSecret, 'hex');
  }

  /** The request-level entry point: identity → verdict → decision. */
  async decide(req: Request): Promise<Decision> {
    const identity = await this.opts.identity(req);
    if (!identity || !identity.handle) return { kind: 'no-identity', status: 401 };
    const handle = normalizeHandle(identity.handle);
    if (!handle) return { kind: 'no-identity', status: 401 }; // not even an email shape
    if (!identity.emailVerified) {
      // 08 T9: apps that assert unverified emails break the model — refuse
      // rather than mint authority the WoT cannot ground. Document this.
      return { kind: 'unverified', identity: { ...identity, handle }, status: 403 };
    }
    let verdict: Verdict;
    try {
      verdict = await this.verdictFor(handle);
    } catch (e) {
      return { kind: 'unavailable', status: 503, reason: (e as Error).message };
    }
    if (verdict.allow) return { kind: 'allow', identity: { ...identity, handle }, verdict };
    return { kind: 'deny', identity: { ...identity, handle }, verdict, status: 403 };
  }

  /** Allow → mint the extension-handoff grant (02 step 4); deny → refuse. */
  async grantFor(req: Request): Promise<GrantResponse | Decision> {
    const d = await this.decide(req);
    if (d.kind !== 'allow') return d;
    const now = this.now();
    const payload = {
      v: 1,
      typ: 'grant',
      handle: d.identity.handle,
      origin: this.opts.origin,
      iat: now,
      exp: now + this.opts.grantTtl,
      jti: randomBytes(16).toString('hex'),
      email_verified: true,
      ...(d.identity.inviteCode ? { invite_code: d.identity.inviteCode } : {}),
    };
    return { grant: encodeGrant(payload, Buffer.from(this.opts.grantSecret, 'hex')), expires_in: this.opts.grantTtl };
  }

  /** Standard responses for the deny/rejection surface (04: explain the fix). */
  responseFor(d: Decision): Response {
    switch (d.kind) {
      case 'allow':
        throw new Error('wotGuard: responseFor called on an allow');
      case 'no-identity':
        return new Response('Login required before the Web of Trust is consulted.', {
          status: 401,
          headers: { 'content-type': 'text/plain; charset=utf-8' },
        });
      case 'unverified':
        return new Response(
          'This site must present a VERIFIED email to the Web of Trust; the configured login does not. Refusing (08 T9).',
          { status: 403, headers: { 'content-type': 'text/plain; charset=utf-8' } }
        );
      case 'deny':
        return new Response(renderDenyPage(d.identity.handle, d.verdict), {
          status: 403,
          headers: { 'content-type': 'text/html; charset=utf-8' },
        });
      case 'unavailable':
        return new Response(`Trust service unreachable (${d.reason}); failing closed.`, {
          status: 503,
          headers: { 'content-type': 'text/plain; charset=utf-8', 'retry-after': '10' },
        });
    }
  }

  /** Cached per handle until the verdict expires (07: 120 s cache). A
   * policy-epoch change clears the whole cache immediately (05: mid-flight
   * sessions/decisions re-validate on an Owner config flip). */
  private async verdictFor(handle: string): Promise<Verdict> {
    const now = this.now();
    const hit = this.cache.get(handle);
    if (hit && hit.expiresAt > now) return hit.verdict;

    const iss = await this.discoverServiceKey();
    const res = await this.call('/api/v1/verdict', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${this.opts.serviceToken}` },
      body: JSON.stringify({ handle, origin: this.opts.origin }),
    });
    if (!res.ok) throw new Error(`verdict query failed: HTTP ${res.status}`);
    const body = (await res.json()) as { verdict?: unknown; policy_epoch?: number };
    if (typeof body.verdict !== 'string') throw new Error('verdict query returned no verdict');

    let verified: Verdict;
    try {
      verified = verifyVerdict(body.verdict, { now, aud: this.opts.origin, iss: iss ?? undefined });
    } catch (e) {
      // a seal failure may mean the service rotated its key: refresh once,
      // then surface the failure — never accept an unverified verdict
      if (e instanceof VerifyError && e.code === 'jws') {
        this.serviceKeyId = null;
        const fresh = await this.discoverServiceKey();
        verified = verifyVerdict(body.verdict, { now, aud: this.opts.origin, iss: fresh ?? undefined });
      } else {
        throw e;
      }
    }
    if (this.lastEpoch !== null && verified.policy_epoch !== this.lastEpoch) {
      this.cache.clear(); // epoch flip: every cached verdict is stale (T10)
    }
    this.lastEpoch = verified.policy_epoch;
    this.cache.set(handle, { verdict: verified, expiresAt: verified.exp });
    return verified;
  }

  private async discoverServiceKey(): Promise<string | null> {
    if (this.serviceKeyId) return this.serviceKeyId;
    try {
      const res = await this.call('/.well-known/wotcher');
      if (!res.ok) return null;
      const doc = (await res.json()) as { service_key_id?: string };
      this.serviceKeyId = typeof doc.service_key_id === 'string' ? doc.service_key_id : null;
      return this.serviceKeyId;
    } catch {
      return null;
    }
  }

  private call(path: string, init?: RequestInit): Promise<Response> {
    const base = this.opts.woTcher.replace(/\/+$/, '');
    const f = this.opts.fetchImpl ?? fetch;
    return f(base + path, { cache: 'no-store', ...init });
  }
}

/** One-stop factory mirroring 07's `wotGuard(opts)`. */
export function wotGuard(options: WotGuardOptions): WotGuard {
  return new WotGuard(options);
}
