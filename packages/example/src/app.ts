import { Hono, type Context, type Next } from 'hono';
import { setCookie, deleteCookie } from 'hono/cookie';
import { wotGuard, type Decision, type Identity, type WotGuard } from '@wotcher/guard';

/**
 * Example app: an authn middleware (a *fake* IdP here — cookie login that
 * asserts a verified email) followed by the WoT middleware (wotGuard). This
 * is the "embedded library" deployment shape from 07. The same guard works
 * as a proxy in front of un-moddable apps (proxy guard shape); nothing here
 * is Hono-specific beyond cookie plumbing.
 */

export interface DemoDeps {
  guard: WotGuard;
}

/** read the principal the (fake) authn middleware set. Real apps read their
 * OIDC session here instead. Only `email_verified` becomes a handle (08 T9). */
export function identityFromReq(req: Request): Identity | null {
  const raw = /(?:^|;\s*)demo_identity=([^;]+)/.exec(req.headers.get('cookie') ?? '')?.[1];
  if (!raw) return null;
  try {
    const p = JSON.parse(decodeURIComponent(raw)) as {
      email?: string;
      verified?: boolean;
      invite?: string;
    };
    if (!p.email) return null;
    return { handle: p.email, emailVerified: p.verified === true, ...(p.invite ? { inviteCode: p.invite } : {}) };
  } catch {
    return null;
  }
}

type DemoEnv = { Variables: { wot: Extract<Decision, { kind: 'allow' }> } };

export function createDemoApp(deps: DemoDeps): Hono<DemoEnv> {
  const { guard } = deps;
  const app = new Hono<DemoEnv>();

  // ---- fake IdP: login sets the verified-email cookie (replaces OIDC) ----
  app.post('/login', async (c) => {
    const body = await c.req.parseBody();
    const email = String(body.email ?? '');
    const verified = String(body.verified ?? 'true') !== 'false';
    const invite = body.invite ? String(body.invite) : undefined;
    if (!email) return c.json({ error: 'email required' }, 400);
    // Hono encodes the cookie value itself — pass raw JSON, not pre-encoded
    setCookie(c, 'demo_identity', JSON.stringify({ email, verified, ...(invite ? { invite } : {}) }), {
      path: '/',
      httpOnly: true,
      sameSite: 'Lax',
    });
    return c.json({ ok: true, email, verified });
  });

  app.post('/logout', (c) => {
    deleteCookie(c, 'demo_identity', { path: '/' });
    return c.json({ ok: true });
  });

  // ---- the WoT middleware: verdict-gates everything below it ----
  const guardMiddleware = async (c: Context<DemoEnv>, next: Next) => {
    const decision = await guard.decide(c.req.raw);
    if (decision.kind !== 'allow') return guard.responseFor(decision);
    c.set('wot', decision);
    await next();
  };

  // A protected route: only handles the WoT says are allowed get here.
  app.get('/private', guardMiddleware, (c) => {
    const d = c.get('wot');
    return c.json({
      secret: 'the files',
      handle: d.identity.handle,
      trust_level: d.verdict.level,
    });
  });

  // ---- extension handoff (02 step 4): same-origin grant mint for WoTched ----
  // The plugin's content script fetches this while the user is logged in and
  // verdict-allowed; it exchanges the grant for a session token at the
  // WoTcher. No plugin → this route is simply never called; login is identical.
  app.post('/wot/grant', guardMiddleware, async (c) => {
    const out = await guard.grantFor(c.req.raw);
    if ('grant' in out) return c.json(out);
    return guard.responseFor(out);
  });

  // Public landing (proves login never engages the plugin, invariant 1).
  app.get('/', (c) => {
    const who = identityFromReq(c.req.raw);
    return c.json({ ok: true, signed_in_as: who?.handle ?? null });
  });

  return app;
}

/** Re-exported so the demo/test can build a guard with the same options. */
export { wotGuard };
