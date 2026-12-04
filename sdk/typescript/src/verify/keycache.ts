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

/**
 * Collects keys retired strictly before `seq` for the post-failure
 * `signed by key ... after its key.retire` diagnostic.
 *
 * Uses `Number.isSafeInteger(seq)` rather than `Number.isInteger(seq)` so
 * integer values past 2^53 (which lose precision in JS numbers and are parsed
 * as floats where Python's `isinstance(seq, int)` is false) produce the same
 * `unknown kid` wording as the Python verifier (`tracekit/verify/v2.py`).
 */
export function retiredKeysAt(timeline: Iterable<TimedKey>, seq: unknown): Map<string, Uint8Array> {
  const retired = new Map<string, Uint8Array>();
  if (Number.isSafeInteger(seq)) {
    for (const k of timeline) if (k.until !== null && toNum(k.until) < (seq as number)) retired.set(k.kid, k.spki);
  }
  return retired;
}

/**
 * Commits one pre-verified batch of run records in strict `run_seq` order,
 * enforcing the per-run `limit` (`RUN_PROBLEMS`) before each record so
 * bounded async batching stops at the exact same `run_seq` and reports the
 * exact same `unchecked` count and cutoff message as sequential verification.
 */
export function commitRunBatch(
  start: number,
  totalRecords: number,
  runLabel: () => string,
  marks: number,
  limit: number,
  chainErrs: readonly (string | null)[],
  probs: readonly (readonly string[])[],
  errs: readonly unknown[],
  syncErr: unknown,
  noErr: unknown,
  problems: string[],
  chain: string[],
): { stopped: boolean; unchecked: number } {
  for (let k = 0; k < chainErrs.length; k++) {
    const i = start + k;
    if (problems.length + chain.length - marks >= limit) {
      const rem = totalRecords - i;
      chain.push(`run ${runLabel()}: ${rem} record(s) from run_seq ${i} on not checked, after ${limit} problems in the run`);
      return { stopped: true, unchecked: rem };
    }
    if (chainErrs[k] !== null) chain.push(chainErrs[k]!);
    if (syncErr !== noErr && k === chainErrs.length - 1) throw syncErr;
    if (errs[k] !== noErr) throw errs[k];
    for (const p of probs[k]) problems.push(p);
  }
  return { stopped: false, unchecked: 0 };
}
