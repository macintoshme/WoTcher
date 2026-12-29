import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { canonicalize, generateKey, signArtifact, strictParse, type KeyPair } from '@wotcher/protocol';
import { createService, type Service } from '../src/service.js';
import { encodeGrant, mintGrant } from '../src/sessions.js';

/** canonical text of any valid transport JSON (what the journal stores) */
export function canonicalText(raw: string): string {
  return canonicalize(strictParse(raw)) as string;
}

/** TEST ONLY deterministic keys — public seeds, never real identities. */
export function testKey(label: string): KeyPair {
  return generateKey(
    new Uint8Array(createHash('sha256').update(`WOT TEST ONLY ${label}`).digest())
  );
}

export const SITE = 'https://wot.example.net';
export const H = {
  owner: 'owner@example.net',
  mod1: 'mod1@example.net',
  alice: 'alice@example.com',
  bob: 'bob@example.com',
  carol: 'carol@example.com',
  dave: 'dave@example.com',
};

export interface Harness {
  svc: Service;
  dir: string;
  cfgPath: string;
  keys: Record<'owner' | 'mod1' | 'alice' | 'bob' | 'carol' | 'dave', KeyPair>;
  now: number;
  /** full client flow: mint grant (as middleware) → redeem → token */
  login(handle: string, key: KeyPair, inviteExempt?: boolean): Promise<string>;
  snapshotRaw(
    key: KeyPair,
    entries: Record<string, { level: string; since?: number }>,
    baseSlot: number,
    over?: Record<string, unknown>
  ): string;
  req(
    method: string,
    path: string,
    opts?: { body?: string | object; token?: string; headers?: Record<string, string> }
  ): Promise<{ status: number; json: any }>;  
}

export function writeSecret(dir: string, name: string, bytes: Uint8Array | Buffer): string {
  const path = join(dir, name);
  writeFileSync(path, Buffer.from(bytes).toString('hex') + '\n');
  return path;
}

export function configText(dir: string, ownerKeyId: string, moderators: string[]): string {
  return `
site:
  origin: ${SITE}
  service_key: ${join(dir, 'service.key')}
owner: ${ownerKeyId}
moderators: [${moderators.join(', ')}]
policy:
  anchors: []
  seasoning:
    delay: 168h
    invite_exempt: true
  burst:
    threshold: 10
    window: 168h
    cooldown: match
    auto_pause: true
session:
  token_ttl: 15m
  refresh_cap: 2
  chain_window: 24h
  grant_secret: ${join(dir, 'grant.key')}
  grant_ttl: 60s
governance:
  report_rate_limit: 1d
  reports_per_window: 2
  service_token: ${join(dir, 'service_token.key')}
rate_limits:
  ip_requests_per_min: 1000
  snapshot_writes_per_hour: 100
storage: ${join(dir, 'db')}
witnesses: []
`;
}

export async function harness(opts?: {
  now?: () => number;
  /** rewrite the generated YAML before boot (e.g. tune policy.burst) */
  config?: (text: string) => string;
}): Promise<Harness> {
  const dir = mkdtempSync(join(tmpdir(), 'wotcher-test-'));
  const clock = opts?.now ?? (() => Math.floor(Date.now() / 1000));
  const keys = {
    owner: testKey('owner'),
    mod1: testKey('mod1'),
    alice: testKey('alice'),
    bob: testKey('bob'),
    carol: testKey('carol'),
    dave: testKey('dave'),
  };
  writeSecret(dir, 'service.key', testKey('service').secretKey);
  writeSecret(dir, 'grant.key', new Uint8Array(32).fill(7));
  writeSecret(dir, 'service_token.key', new Uint8Array(32).fill(9));
  const cfgPath = join(dir, 'wotcher.yaml');
  const cfgText = opts?.config?.(configText(dir, keys.owner.keyId, [keys.mod1.keyId])) ??
    configText(dir, keys.owner.keyId, [keys.mod1.keyId]);
  writeFileSync(cfgPath, cfgText);

  const svc = createService(cfgPath, { log: () => {}, now: clock });
  const now = Math.floor(Date.now() / 1000);

  async function login(handle: string, key: KeyPair, inviteExempt = true): Promise<string> {
    const grant = encodeGrant(
      mintGrant({ handle, origin: SITE, now: clock(), ttlSeconds: 60, inviteExempt }),
      svc.grantSecret
    );
    const res = await svc.app.request('/api/v1/session', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ grant, key: key.keyId }),
    });
    if (res.status !== 200) throw new Error(`login failed: ${res.status} ${await res.text()}`);
    return (await res.json()).token as string;
  }

  function snapshotRaw(
    key: KeyPair,
    entries: Record<string, { level: string; since?: number }>,
    baseSlot: number,
    over: Record<string, unknown> = {}
  ): string {
    return signArtifact(
      {
        v: 1,
        type: 'snapshot',
        site: SITE,
        base_slot: baseSlot,
        published_at: clock(),
        entries,
        ...over,
      },
      key
    );
  }

  async function req(
    method: string,
    path: string,
    opts: { body?: string | object; token?: string; headers?: Record<string, string> } = {}
  ): Promise<{ status: number; json: any }>  
  {
    const headers: Record<string, string> = { ...opts.headers };
    if (opts.token) headers.authorization = `Bearer ${opts.token}`;
    let body: string | undefined;
    if (typeof opts.body === 'string') body = opts.body;
    else if (opts.body !== undefined) {
      body = JSON.stringify(opts.body);
      headers['content-type'] ??= 'application/json';
    }
    const res = await svc.app.request(path, { method, headers, body });
    let json: unknown = null;
    try {
      json = await res.json();
    } catch {
      /* non-JSON response */
    }
    return { status: res.status, json };
  }

  return { svc, dir, cfgPath, keys, now, login, snapshotRaw, req };
}
