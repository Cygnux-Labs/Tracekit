/**
 * Per-verify() active key-interval cache: caches the maximal safe-integer interval [lo, hi]
 * over which the set of active signing keys is constant. Non-safe integers (including floats
 * above 2^53 where f - 1 or u + 1 would round) bypass the cache and scan directly.
 */
export type TimedKey = { spki: Uint8Array; kid: string; from: unknown; until: unknown };

function toNum(v: unknown): number {
  if (typeof v === "number") return v;
  if (typeof v === "boolean") return Number(v);
  const kind = v === null ? "null" : Array.isArray(v) ? "array" : typeof v;
  throw new TypeError(`${kind} is not a number`);
}

export class KeyCache {
  private entry: { lo: number | null; hi: number | null; map: Map<string, Uint8Array> } | null = null;

  invalidate() {
    this.entry = null;
  }

  at(timeline: Iterable<TimedKey>, seq: number): Map<string, Uint8Array> {
    const c = this.entry;
    if (c !== null && Number.isSafeInteger(seq)
        && (c.lo === null || c.lo <= seq) && (c.hi === null || seq <= c.hi))
      return c.map;
    const map = new Map<string, Uint8Array>();
    let cacheable = Number.isSafeInteger(seq);
    let lo: number | null = null, hi: number | null = null;
    for (const k of timeline) {
      const f = toNum(k.from);
      const u = k.until === null ? null : toNum(k.until);
      if (f <= seq && (u === null || seq <= u)) {
        map.set(k.kid, k.spki);
        if (cacheable) {
          if (!Number.isSafeInteger(f)) cacheable = false;
          else if (lo === null || f > lo) lo = f;
          if (u !== null) {
            if (!Number.isSafeInteger(u)) cacheable = false;
            else if (hi === null || u < hi) hi = u;
          }
        }
      } else if (f > seq) {
        if (cacheable) {
          const bound = f - 1;
          if (!Number.isSafeInteger(f) || !Number.isSafeInteger(bound)) cacheable = false;
          else if (hi === null || bound < hi) hi = bound;
        }
      } else if (u !== null && u < seq) {
        if (cacheable) {
          const bound = u + 1;
          if (!Number.isSafeInteger(u) || !Number.isSafeInteger(bound)) cacheable = false;
          else if (lo === null || bound > lo) lo = bound;
        }
      }
    }
    if (cacheable) this.entry = { lo, hi, map };
    return map;
  }
}
