/**
 * Slot compare-and-swap (05: Sync = compare-and-swap; D011).
 * Per handle: current slot starts at 0 (no snapshot published). A publish
 * with base_slot == current is accepted and occupies slot base+1.
 * stale  → 409 + the client re-merges and retries;
 * future → policy-reject (a client cannot claim slots ahead of the ledger).
 */
export type CasResult =
  | { ok: true; slot: number }
  | { ok: false; reason: 'stale' | 'future'; current: number };

export function casAdvance(current: number, base: number): CasResult {
  if (!Number.isInteger(current) || current < 0 || !Number.isInteger(base) || base < 0) {
    throw new Error('slots must be non-negative integers');
  }
  if (base < current) return { ok: false, reason: 'stale', current };
  if (base > current) return { ok: false, reason: 'future', current };
  return { ok: true, slot: base + 1 };
}

/** Pure in-memory ledger — Phase 1 wraps persistence around this. */
export class SlotLedger {
  private readonly slots = new Map<string, number>();

  current(handle: string): number {
    return this.slots.get(handle) ?? 0;
  }

  apply(handle: string, base: number): CasResult {
    const result = casAdvance(this.current(handle), base);
    if (result.ok) this.slots.set(handle, result.slot);
    return result;
  }
}
