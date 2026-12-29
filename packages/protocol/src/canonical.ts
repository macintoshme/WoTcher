import canonicalizeImport from 'canonicalize';

/**
 * RFC 8785 canonical JSON (05 rule 1) via the reference implementation
 * (erdtman/canonicalize). The package is CJS with an ESM-style .d.ts, so
 * the default import's shape depends on the loader; normalize both.
 */
type CanonicalizeFn = (input: unknown) => string | undefined;

const canonicalize: CanonicalizeFn =
  typeof canonicalizeImport === 'function'
    ? (canonicalizeImport as unknown as CanonicalizeFn)
    : (canonicalizeImport as unknown as { default: CanonicalizeFn }).default;

export { canonicalize };
