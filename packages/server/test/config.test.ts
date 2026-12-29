import { describe, expect, it } from 'vitest';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { configText, harness, testKey } from './helpers.js';
import { createService } from '../src/service.js';
import { loadConfig, policyDigest } from '../src/config.js';

describe('config + policy epoch (07)', () => {
  it('strict config: unknown keys and non-fingerprint owners are refused', async () => {
    const t = await harness();
    const dir = t.dir;
    expect(() => loadConfigFrom(dir + '/bad1.yaml', `
site:
  origin: https://wot.example.net
  service_key: ${join(dir, 'service.key')}
owner: someone@example.com      # must be a wot1 key id (AGENTS/07)
moderators: []
session: { grant_secret: ${join(dir, 'grant.key')} }
governance: { service_token: ${join(dir, 'service_token.key')} }
storage: ${join(dir, 'db')}
`)).toThrow();
    expect(() => loadConfigFrom(dir + '/bad2.yaml', configText(dir, testKey('o').keyId, []) + '\nextra_key: nope\n')).toThrow();
    t.svc.close();
  });

  it('policy epoch bumps when governance-relevant config changes; not otherwise', async () => {
    const t = await harness();
    expect(t.svc.policyEpoch).toBe(1);
    t.svc.close();

    // reload identical config: epoch unchanged
    const again = createService(t.cfgPath, { log: () => {} });
    expect(again.policyEpoch).toBe(1);
    again.close();

    // add a moderator: digest change → epoch 2 (sessions must re-validate)
    const mod2 = testKey('mod2');
    writeFileSync(t.cfgPath, configText(t.dir, t.keys.owner.keyId, [t.keys.mod1.keyId, mod2.keyId]));
    const bumped = createService(t.cfgPath, { log: () => {} });
    expect(bumped.policyEpoch).toBe(2);
    bumped.close();
  });

  it('policy digest ignores non-governance knobs (storage path, rate limits)', async () => {
    const t = await harness();
    const cfg = loadConfig(t.cfgPath);
    const digestA = policyDigest(cfg);
    const mutated = { ...cfg, storage: '/var/whatever/else', rate_limits: { ...cfg.rate_limits, ip_requests_per_min: 1 } };
    expect(policyDigest(mutated)).toBe(digestA);
    t.svc.close();
  });
});

function loadConfigFrom(path: string, text: string) {
  writeFileSync(path, text);
  return loadConfig(path);
}
