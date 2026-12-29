import type { VerifyCode } from '@wotcher/protocol';

/** Structured, versioned errors (07): clients distinguish policy-reject from format-reject. */
export const ERROR_VERSION = 'wotcher/v1';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly extra?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'ApiError';
  }

  toBody(): Record<string, unknown> {
    return { error: { version: ERROR_VERSION, code: this.code, message: this.message, ...this.extra } };
  }
}

/** Wire reject codes → HTTP status (protocol codes are the stable surface). */
export const VERIFY_HTTP: Record<VerifyCode, number> = {
  parse: 400,
  limits: 413,
  schema: 400,
  'time-window': 400,
  'origin-mismatch': 400,
  jws: 401,
  revoked: 403,
};
