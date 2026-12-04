/**
 * JCS (RFC 8785) and the strict parser of docs/format-v2.md §1, byte for byte (tests/vectors/jcs.jsonl).
 * Strict: bytes that are not UTF-8, duplicate keys, NaN/±Infinity (and overflow such as 1e400), lone surrogates and
 * integer tokens (no `.` or exponent) outside ±(2^53-1) are refused, and so are arrays and objects nested deeper than
 * MAX_DEPTH. No node: imports: browsers load this too.
 */

/** A string as Python's repr() writes it, as the reference verifier's messages quote names and keys. */
export function repr(s: string): string {
  const q = s.includes("'") && !s.includes('"') ? '"' : "'";
  const named: Record<string, string> = { "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", [q]: "\\" + q };
  // lean: control characters only; Python also escapes other code points it can't print (U+0080..U+009F, U+2028...)
  return q + s.replace(/[\\'"\x00-\x1f\x7f]/g, (c) => named[c] ?? (c === "'" || c === '"' ? c
    : "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"))) + q;
}

/** `code` is one of: invalid_utf8, syntax, duplicate_key, non_finite, int_range, lone_surrogate, depth. */
export class StrictJSONError extends Error {
  constructor(readonly code: string, message: string) {
    super(`${code}: ${message}`);
  }
}

const ESC = /\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})/y;
const NUM = /-?(?:0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/y;
export const MAX_DEPTH = 128;
const LONE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const UTF8_FATAL = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Where number tokens with a fraction or exponent sit (container -> keys): JSON Schema's "integer" excludes them. */
export type Floats = WeakMap<object, Set<string | number>>;

export function strictParse(text: string, floats?: Floats): unknown {
  let i = 0;
  let float = false;   // the last value read was a number token with a fraction or exponent
  const mark = (o: object, k: string | number) => {
    if (!float || !floats) return;
    let s = floats.get(o);
    if (!s) floats.set(o, s = new Set());
    s.add(k);
  };
  const fail = (code: string, msg: string): never => { throw new StrictJSONError(code, msg); };
  const ws = () => {
    for (let c; (c = text.charCodeAt(i)) === 0x20 || c === 0x0a || c === 0x0d || c === 0x09;) i++;
  };
  const match = (re: RegExp) => {
    re.lastIndex = i;
    const m = re.exec(text);
    if (m) i = re.lastIndex;
    return m;
  };
  const str = (): string => {   // a loop, not one regex: V8 runs out of regex stack on strings of millions of characters
    const start = i;
    if (text.charCodeAt(i++) !== 0x22) fail("syntax", `string expected at ${start}`);
    let simple = true;
    for (let c; (c = text.charCodeAt(i)) !== 0x22;) {
      if (c === 0x5c) {
        simple = false;
        match(ESC) ?? fail("syntax", `bad escape at ${i}`);
      } else if (c < 0x20 || Number.isNaN(c)) {
        fail("syntax", `unterminated string at ${start}`);
      } else {
        if (c >= 0x80) simple = false;
        i++;
      }
    }
    if (simple) {
      const end = i++;
      // V8 SlicedStrings (len >= 13) pin the full parent JSONL line in memory; JSON.parse allocates a flat string.
      return end - start - 1 < 13 ? text.slice(start + 1, end) : JSON.parse(text.slice(start, end + 1));
    }
    const raw = text.slice(start, ++i), s: string = JSON.parse(raw);
    if (LONE.test(s)) fail("lone_surrogate", raw.slice(0, 80));
    return s;
  };
  const expect = (code: number, ch: string) => {
    ws();
    if (text.charCodeAt(i++) !== code) fail("syntax", `${ch} expected at ${i - 1}`);
  };
  const value = (depth: number): unknown => {
    float = false;
    ws();
    const c = text.charCodeAt(i);
    if ((c === 0x7b || c === 0x5b) && depth === MAX_DEPTH) fail("depth", `nesting deeper than ${MAX_DEPTH}`);
    if (c === 0x7b) {
      i++;
      const o: Record<string, unknown> = {};
      ws();
      if (text.charCodeAt(i) === 0x7d) return i++, o;
      do {
        ws();
        const k = str();
        if (Object.hasOwn(o, k)) fail("duplicate_key", repr(k));
        expect(0x3a, ":");
        const v = value(depth + 1);
        if (k === "__proto__") Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
        else o[k] = v;
        mark(o, k);
        ws();
      } while (text.charCodeAt(i) === 0x2c && ++i);
      expect(0x7d, "}");
      float = false;
      return o;
    }
    if (c === 0x5b) {
      i++;
      const a: unknown[] = [];
      ws();
      if (text.charCodeAt(i) === 0x5d) return i++, a;
      do a.push(value(depth + 1)), mark(a, a.length - 1); while ((ws(), text.charCodeAt(i) === 0x2c) && ++i);
      expect(0x5d, "]");
      float = false;
      return a;
    }
    if (c === 0x22) return str();
    if (c === 0x74 && text.startsWith("true", i)) return (i += 4), true;
    if (c === 0x66 && text.startsWith("false", i)) return (i += 5), false;
    if (c === 0x6e && text.startsWith("null", i)) return (i += 4), null;
    if (c === 0x4e && text.startsWith("NaN", i)) fail("non_finite", "NaN");
    if (c === 0x49 && text.startsWith("Infinity", i)) fail("non_finite", "Infinity");
    if (c === 0x2d && text.startsWith("-Infinity", i)) fail("non_finite", "-Infinity");
    const m = match(NUM) ?? fail("syntax", `value expected at ${i}`);
    const n = Number(m[0]);
    if (!Number.isFinite(n)) fail("non_finite", m[0]);
    if (!m[1] && !m[2] && !Number.isSafeInteger(n)) fail("int_range", m[0]);
    float = !!(m[1] || m[2]);
    return n;
  };
  const v = value(0);
  ws();
  if (i < text.length) fail("syntax", `extra data at ${i}`);
  return v;
}

function canonString(v: string): string {
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x20 || c === 0x22 || c === 0x5c || c >= 0x80) {
      if (LONE.test(v)) throw new StrictJSONError("lone_surrogate", JSON.stringify(v));
      return JSON.stringify(v);
    }
  }
  return `"${v}"`;
}

/** JCS text of a JSON value; StrictJSONError for anything JCS can't encode. */
export function canonicalize(v: unknown): string {
  if (typeof v === "string") return canonString(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new StrictJSONError("non_finite", String(v));
    return JSON.stringify(v);   // ECMAScript Number::toString, -0 as 0: what JCS specifies
  }
  if (v === null || typeof v === "boolean") return String(v);
  if (Array.isArray(v)) {
    let out = "[";
    for (let i = 0; i < v.length; i++) {
      if (i) out += ",";
      out += canonicalize(v[i]);
    }
    return out + "]";
  }
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    const keys = Object.keys(o).sort();   // UTF-16 order
    let out = "{";
    for (let i = 0; i < keys.length; i++) {
      if (i) out += ",";
      const k = keys[i];
      out += `${canonString(k)}:${canonicalize(o[k])}`;
    }
    return out + "}";
  }
  throw new StrictJSONError("syntax", `${typeof v} is not JSON`);
}

/** strictParse of UTF-8 bytes (a byte order mark is not whitespace). */
export function strictParseBytes(data: Uint8Array, floats?: Floats): unknown {
  let text: string;
  try {
    text = UTF8_FATAL.decode(data);
  } catch {
    throw new StrictJSONError("invalid_utf8", "not UTF-8");
  }
  return strictParse(text, floats);
}
