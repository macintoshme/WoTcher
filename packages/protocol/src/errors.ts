/** Machine-readable rejection codes (07: structured, versioned errors). */
export type VerifyCode =
  | 'parse' // not parseable strict JSON / duplicate keys / trailing data
  | 'limits' // byte or count caps exceeded
  | 'schema' // unknown field, bad type, bad enum, non-normalized handle
  | 'time-window' // published_at outside the accepted window
  | 'origin-mismatch' // artifact's site != expected origin
  | 'jws' // envelope malformed, alg/b64/kid rejected, seal broken
  | 'revoked'; // signer key has a published revocation

export class VerifyError extends Error {
  constructor(
    public readonly code: VerifyCode,
    message: string
  ) {
    super(`${code}: ${message}`);
    this.name = 'VerifyError';
  }
}

export class StrictJsonError extends Error {
  constructor(
    message: string,
    public readonly position: number
  ) {
    super(`${message} at offset ${position}`);
    this.name = 'StrictJsonError';
  }
}
