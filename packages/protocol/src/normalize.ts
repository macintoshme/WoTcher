import { domainToASCII } from 'node:url';

/**
 * Handle normalization (05, D014): casefolded + IDN-normalized mailbox
 * equality ONLY. No dot-folding, no plus-stripping, no alias merging —
 * `a.b+c@example.com` and `ab@example.com` are distinct identities.
 * Domain goes through WHATWG UTS #46 (domainToASCII): casefold + NFC +
 * punycode. The local part is ASCII/Unicode casefolded only.
 */
export function normalizeHandle(h: unknown): string | null {
  if (typeof h !== 'string') return null;
  const at = h.lastIndexOf('@');
  if (at <= 0 || at !== h.indexOf('@') || at === h.length - 1) return null;
  const local = h.slice(0, at);
  const domain = h.slice(at + 1);
  if (local.length === 0 || /[\s@]/.test(local)) return null;
  const asciiDomain = domainToASCII(domain.toLowerCase());
  if (asciiDomain === '') return null; // UTS #46 rejects
  return `${local.toLowerCase()}@${asciiDomain}`;
}

/** An entry key is valid only if it is ALREADY normalized (D014: case
 * variants are an impersonation vector, so verifiers must reject them). */
export function isNormalizedHandle(h: string): boolean {
  return normalizeHandle(h) === h;
}
