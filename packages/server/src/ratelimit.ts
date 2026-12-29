/** Fixed-window counters, per key and per IP (07: rate limits per key + per IP). */
export class RateLimiter {
  private hits = new Map<string, { count: number; resetAt: number }>();

  /** Returns { allowed, retryAfter } — caller maps to 429 with Retry-After. */
  allow(key: string, cap: number, windowSec: number, now: number): { allowed: boolean; retryAfter: number } {
    const slot = this.hits.get(key);
    if (!slot || slot.resetAt <= now) {
      this.hits.set(key, { count: 1, resetAt: now + windowSec });
      return { allowed: true, retryAfter: 0 };
    }
    if (slot.count >= cap) return { allowed: false, retryAfter: slot.resetAt - now };
    slot.count++;
    return { allowed: true, retryAfter: 0 };
  }

  /** Opportunistic cleanup so idle keys don't leak memory. */
  sweep(now: number): void {
    for (const [k, v] of this.hits) if (v.resetAt <= now) this.hits.delete(k);
  }
}
