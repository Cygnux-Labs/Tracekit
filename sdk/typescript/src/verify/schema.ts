/**
 * The JSON Schema 2020-12 subset tracekit.event.v2.json uses (docs/format-v2.md §3): type, const, enum, required,
 * properties, additionalProperties, propertyNames, items, oneOf, allOf, if/then, $ref to #/$defs, pattern (full match,
 * ASCII), minimum, maximum, minLength, maxLength (code points), minItems, maxItems. "integer" excludes number tokens
 * written with a fraction or exponent. Any other keyword throws, so the schema can't silently lose a check.
 */
import type { Floats } from "./jcs.js";
import SCHEMA from "./tracekit.event.v2.json" with { type: "json" };

type Schema = { [keyword: string]: any };

const KEYWORDS = new Set(["type", "const", "enum", "required", "properties", "additionalProperties", "propertyNames",
  "items", "oneOf", "allOf", "if", "then", "$ref", "pattern", "minimum", "maximum", "minLength", "maxLength", "minItems",
  "maxItems", "$schema", "$id", "$defs", "title", "description"]);
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isNumber = (v: unknown): v is number => typeof v === "number";
const PATTERNS = new Map<string, RegExp>();

/** JSON equality with numbers and booleans compared as numbers, as the reference's Python does. */
export function same(a: unknown, b: unknown): boolean {
  if ((isNumber(a) || typeof a === "boolean") && (isNumber(b) || typeof b === "boolean")) return Number(a) === Number(b);
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => same(x, b[i]));
  if (isObject(a) && isObject(b)) {
    const k = Object.keys(a);
    return k.length === Object.keys(b).length && k.every((x) => Object.hasOwn(b, x) && same(a[x], b[x]));
  }
  return a === b;
}

type Validator = (v: unknown, path: string, errs: string[], float: boolean, floats: Floats) => void;

function codePoints(s: string): number {
  let n = s.length;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        n--;
        i++;
      }
    }
  }
  return n;
}

function makeTypeMatcher(ts: string[]): (v: unknown, float: boolean) => boolean {
  if (ts.length === 1) {
    const t = ts[0];
    if (t === "string") return (v) => typeof v === "string";
    if (t === "object") return (v) => isObject(v);
    if (t === "array") return (v) => Array.isArray(v);
    if (t === "boolean") return (v) => typeof v === "boolean";
    if (t === "null") return (v) => v === null;
    if (t === "integer") return (v, float) => typeof v === "number" && Number.isInteger(v) && !float;
    if (t === "number") return (v) => typeof v === "number";
  }
  if (ts.length === 2 && ((ts[0] === "string" && ts[1] === "null") || (ts[0] === "null" && ts[1] === "string")))
    return (v) => typeof v === "string" || v === null;
  return (v, float) => ts.some((t) => t === "integer" ? isNumber(v) && Number.isInteger(v) && !float
    : t === "number" ? isNumber(v) : t === "object" ? isObject(v) : t === "array" ? Array.isArray(v)
      : t === "null" ? v === null : typeof v === t);
}

/** Match `{ if: { properties: { [prop]: { const: strVal } } }, then: thenSchema }` for O(1) dispatch. */
function matchTypeDispatch(sub: Schema): { prop: string; val: string; then: Schema } | null {
  if (!isObject(sub)) return null;
  const ks = Object.keys(sub);
  if (ks.length !== 2 || !("if" in sub) || !("then" in sub)) return null;
  const cond = sub.if;
  if (!isObject(cond) || Object.keys(cond).length !== 1 || !("properties" in cond)) return null;
  const props = cond.properties;
  if (!isObject(props)) return null;
  const pks = Object.keys(props);
  if (pks.length !== 1) return null;
  const prop = pks[0], ps = props[prop];
  if (!isObject(ps) || Object.keys(ps).length !== 1 || !("const" in ps) || typeof ps.const !== "string") return null;
  if (!isObject(sub.then)) return null;
  return { prop, val: ps.const, then: sub.then };
}

/** Reference interpreted schema checker (kept for parity tests and recursive $ref back-edges). */
export function checkSchema(v: unknown, s: Schema, root: Schema, path: string, errs: string[], float: boolean,
  floats: Floats) {
  const unknown = Object.keys(s).filter((k) => !KEYWORDS.has(k));
  if (unknown.length) throw new Error(`unknown schema keyword(s) ${unknown} at ${path}`);
  if ("$ref" in s) return checkSchema(v, root.$defs[s.$ref.slice("#/$defs/".length)], root, path, errs, float, floats);
  if ("type" in s) {
    const ts: string[] = Array.isArray(s.type) ? s.type : [s.type];
    const is = (t: string) => t === "integer" ? isNumber(v) && Number.isInteger(v) && !float : t === "number" ? isNumber(v)
      : t === "object" ? isObject(v) : t === "array" ? Array.isArray(v) : t === "null" ? v === null : typeof v === t;
    if (!ts.some(is)) return errs.push(`${path}: expected ${ts.join("/")}`);
  }
  if ("const" in s && !same(v, s.const)) errs.push(`${path}: must be ${JSON.stringify(s.const)}`);
  if ("enum" in s && !s.enum.some((x: unknown) => same(v, x))) errs.push(`${path}: ${JSON.stringify(v)} not in ${JSON.stringify(s.enum)}`);
  if (typeof v === "string") {
    if ("pattern" in s) {
      if (!PATTERNS.has(s.pattern)) PATTERNS.set(s.pattern, new RegExp(`^(?:${s.pattern})$`));
      if (!PATTERNS.get(s.pattern)!.test(v)) errs.push(`${path}: does not match ${s.pattern}`);
    }
    const n = [...v].length;
    if ("minLength" in s && n < s.minLength) errs.push(`${path}: shorter than ${s.minLength}`);
    if ("maxLength" in s && n > s.maxLength) errs.push(`${path}: longer than ${s.maxLength}`);
  }
  if (isNumber(v) && "minimum" in s && v < s.minimum) errs.push(`${path}: below ${s.minimum}`);
  if (isNumber(v) && "maximum" in s && v > s.maximum) errs.push(`${path}: above ${s.maximum}`);
  if (Array.isArray(v) && "maxItems" in s && v.length > s.maxItems) errs.push(`${path}: more than ${s.maxItems} items`);
  if (Array.isArray(v) && "minItems" in s && v.length < s.minItems) errs.push(`${path}: fewer than ${s.minItems} items`);
  if (isObject(v)) {
    for (const k of s.required ?? []) if (!Object.hasOwn(v, k)) errs.push(`${path}: missing required '${k}'`);
    const props = s.properties ?? {}, ap = s.additionalProperties ?? true;
    for (const [k, x] of Object.entries(v)) {
      const f = floats.get(v)?.has(k) ?? false;
      if (Object.hasOwn(props, k)) checkSchema(x, props[k], root, `${path}.${k}`, errs, f, floats);
      else if (ap === false) errs.push(`${path}: unexpected field '${k}'`);
      else if (isObject(ap)) checkSchema(x, ap, root, `${path}.${k}`, errs, f, floats);
      if ("propertyNames" in s) checkSchema(k, s.propertyNames, root, `${path}.${k}`, errs, false, floats);
    }
  }
  if (Array.isArray(v) && "items" in s)
    v.forEach((x, i) => checkSchema(x, s.items, root, `${path}[${i}]`, errs, floats.get(v)?.has(i) ?? false, floats));
  if ("oneOf" in s) {
    const matched = s.oneOf.filter((sub: Schema) => {
      const e: string[] = [];
      checkSchema(v, sub, root, path, e, float, floats);
      return !e.length;
    }).length;
    if (matched !== 1) errs.push(`${path}: must match exactly one alternative (matched ${matched})`);
  }
  for (const sub of s.allOf ?? []) checkSchema(v, sub, root, path, errs, float, floats);
  if ("if" in s) {
    const e: string[] = [];
    checkSchema(v, s.if, root, path, e, float, floats);
    if (!e.length && "then" in s) checkSchema(v, s.then, root, path, errs, float, floats);
  }
}

/** Compile a schema node once into a specialized validator with identical semantics to checkSchema. */
export function compileSchema(s: Schema, root: Schema = s, staticPath: string | null = "event",
  refs: ReadonlySet<string> = new Set()): Validator {
  const unknown = Object.keys(s).filter((k) => !KEYWORDS.has(k));
  if (unknown.length) throw new Error(`unknown schema keyword(s) ${unknown} at ${staticPath ?? "$"}`);
  if ("$ref" in s) {
    const ref: string = s.$ref;
    const target = root.$defs[ref.slice("#/$defs/".length)];
    if (refs.has(ref)) {
      return (v, path, errs, float, floats) => checkSchema(v, target, root, staticPath ?? path, errs, float, floats);
    }
    const nextRefs = new Set(refs);
    nextRefs.add(ref);
    return compileSchema(target, root, staticPath, nextRefs);
  }

  const hasType = "type" in s;
  const ts: string[] = hasType ? (Array.isArray(s.type) ? s.type : [s.type]) : [];
  const typeMatch = hasType ? makeTypeMatcher(ts) : null;
  const typeMsg = hasType ? `expected ${ts.join("/")}` : "";

  const hasConst = "const" in s;
  const constVal = s.const;
  const constMsg = hasConst ? `must be ${JSON.stringify(constVal)}` : "";

  const hasEnum = "enum" in s;
  const enumVals: unknown[] = hasEnum ? s.enum : [];
  const enumStrs = hasEnum && enumVals.every((x) => typeof x === "string") ? new Set(enumVals as string[]) : null;
  const enumJson = hasEnum ? JSON.stringify(enumVals) : "";

  const pat: string | undefined = s.pattern;
  const rx = pat !== undefined ? new RegExp(`^(?:${pat})$`) : null;
  const minLen: number | undefined = s.minLength;
  const maxLen: number | undefined = s.maxLength;
  const hasStrChecks = rx !== null || minLen !== undefined || maxLen !== undefined;

  const hasMin = "minimum" in s, minVal: number = s.minimum;
  const hasMax = "maximum" in s, maxVal: number = s.maximum;
  const maxItems: number | undefined = s.maxItems;
  const minItems: number | undefined = s.minItems;
  const itemsFn = "items" in s ? compileSchema(s.items, root, null, refs) : null;
  const hasArrChecks = maxItems !== undefined || minItems !== undefined || itemsFn !== null;

  const required: string[] = s.required ?? [];
  const propMap = new Map<string, [Validator, string | null]>();
  if (s.properties) {
    for (const [k, ps] of Object.entries(s.properties)) {
      const childPath = staticPath !== null ? `${staticPath}.${k}` : null;
      propMap.set(k, [compileSchema(ps as Schema, root, childPath, refs), childPath]);
    }
  }
  const ap = s.additionalProperties ?? true;
  const apFalse = ap === false;
  const apFn = isObject(ap) ? compileSchema(ap, root, null, refs) : null;
  const pnFn = "propertyNames" in s ? compileSchema(s.propertyNames, root, null, refs) : null;
  const checkEntries = propMap.size > 0 || apFalse || apFn !== null || pnFn !== null;
  const hasObjChecks = required.length > 0 || checkEntries;

  const oneOf: Validator[] | null = "oneOf" in s
    ? s.oneOf.map((sub: Schema) => compileSchema(sub, root, staticPath, refs)) : null;

  type AllStep =
    | { kind: "dispatch"; prop: string; table: Map<string, Validator[]>; all: Validator[] }
    | { kind: "sub"; fn: Validator };
  const allSteps: AllStep[] = [];
  if (s.allOf) {
    const raw: Schema[] = s.allOf;
    let i = 0;
    while (i < raw.length) {
      const d = matchTypeDispatch(raw[i]);
      if (d) {
        const prop = d.prop, table = new Map<string, Validator[]>(), all: Validator[] = [];
        while (i < raw.length) {
          const d2 = matchTypeDispatch(raw[i]);
          if (!d2 || d2.prop !== prop) break;
          const fn = compileSchema(d2.then, root, staticPath, refs);
          let list = table.get(d2.val);
          if (!list) table.set(d2.val, list = []);
          list.push(fn);
          all.push(fn);
          i++;
        }
        allSteps.push({ kind: "dispatch", prop, table, all });
      } else {
        allSteps.push({ kind: "sub", fn: compileSchema(raw[i], root, staticPath, refs) });
        i++;
      }
    }
  }

  const ifFn = "if" in s ? compileSchema(s.if, root, staticPath, refs) : null;
  const thenFn = ifFn && "then" in s ? compileSchema(s.then, root, staticPath, refs) : null;

  // Specialized leaf validators for the hottest scalar fields in tracekit.event.v2.json
  if (hasType && ts.length === 1 && ts[0] === "string" && !hasConst && !hasEnum
      && !hasMin && !hasMax && !hasArrChecks && !hasObjChecks && !oneOf && !allSteps.length && !ifFn) {
    return (v, path, errs) => {
      const p = staticPath ?? path;
      if (typeof v !== "string") {
        errs.push(`${p}: ${typeMsg}`);
        return;
      }
      if (rx && !rx.test(v)) errs.push(`${p}: does not match ${pat}`);
      if (minLen !== undefined || maxLen !== undefined) {
        const quickOk = (minLen === undefined || (minLen <= 1 && v.length >= minLen))
          && (maxLen === undefined || v.length <= maxLen);
        if (!quickOk) {
          const n = codePoints(v);
          if (minLen !== undefined && n < minLen) errs.push(`${p}: shorter than ${minLen}`);
          if (maxLen !== undefined && n > maxLen) errs.push(`${p}: longer than ${maxLen}`);
        }
      }
    };
  }

  if (hasType && ts.length === 1 && ts[0] === "integer" && !hasConst && !hasEnum && !hasStrChecks
      && !hasArrChecks && !hasObjChecks && !oneOf && !allSteps.length && !ifFn) {
    return (v, path, errs, float) => {
      const p = staticPath ?? path;
      if (typeof v !== "number" || !Number.isInteger(v) || float) {
        errs.push(`${p}: ${typeMsg}`);
        return;
      }
      if (hasMin && v < minVal) errs.push(`${p}: below ${minVal}`);
      if (hasMax && v > maxVal) errs.push(`${p}: above ${maxVal}`);
    };
  }

  return (v, path, errs, float, floats) => {
    const p = staticPath ?? path;
    if (typeMatch && !typeMatch(v, float)) {
      errs.push(`${p}: ${typeMsg}`);
      return;
    }
    if (hasConst && !same(v, constVal)) errs.push(`${p}: ${constMsg}`);
    if (hasEnum) {
      const ok = enumStrs ? (typeof v === "string" && enumStrs.has(v)) : enumVals.some((x) => same(v, x));
      if (!ok) errs.push(`${p}: ${JSON.stringify(v)} not in ${enumJson}`);
    }
    if (hasStrChecks && typeof v === "string") {
      if (rx && !rx.test(v)) errs.push(`${p}: does not match ${pat}`);
      if (minLen !== undefined || maxLen !== undefined) {
        const quickOk = (minLen === undefined || (minLen <= 1 && v.length >= minLen))
          && (maxLen === undefined || v.length <= maxLen);
        if (!quickOk) {
          const n = codePoints(v);
          if (minLen !== undefined && n < minLen) errs.push(`${p}: shorter than ${minLen}`);
          if (maxLen !== undefined && n > maxLen) errs.push(`${p}: longer than ${maxLen}`);
        }
      }
    }
    if (hasMin && isNumber(v) && v < minVal) errs.push(`${p}: below ${minVal}`);
    if (hasMax && isNumber(v) && v > maxVal) errs.push(`${p}: above ${maxVal}`);
    if (hasArrChecks && Array.isArray(v)) {
      if (maxItems !== undefined && v.length > maxItems) errs.push(`${p}: more than ${maxItems} items`);
      if (minItems !== undefined && v.length < minItems) errs.push(`${p}: fewer than ${minItems} items`);
    }
    if (hasObjChecks && isObject(v)) {
      for (let i = 0; i < required.length; i++) {
        const k = required[i];
        if (!Object.hasOwn(v, k)) errs.push(`${p}: missing required '${k}'`);
      }
      if (checkEntries) {
        const fl = floats.get(v);
        for (const k in v) {
          if (!Object.hasOwn(v, k)) continue;
          const f = fl !== undefined && fl.has(k);
          const entry = propMap.get(k);
          if (entry) entry[0](v[k], entry[1] ?? `${p}.${k}`, errs, f, floats);
          else if (apFalse) errs.push(`${p}: unexpected field '${k}'`);
          else if (apFn) apFn(v[k], `${p}.${k}`, errs, f, floats);
          if (pnFn) pnFn(k, `${p}.${k}`, errs, false, floats);
        }
      }
    }
    if (itemsFn && Array.isArray(v)) {
      const fl = floats.get(v);
      for (let i = 0; i < v.length; i++) itemsFn(v[i], `${p}[${i}]`, errs, fl !== undefined && fl.has(i), floats);
    }
    if (oneOf) {
      let matched = 0;
      for (let i = 0; i < oneOf.length; i++) {
        const e: string[] = [];
        oneOf[i](v, p, e, float, floats);
        if (!e.length) matched++;
      }
      if (matched !== 1) errs.push(`${p}: must match exactly one alternative (matched ${matched})`);
    }
    for (let i = 0; i < allSteps.length; i++) {
      const step = allSteps[i];
      if (step.kind === "dispatch") {
        if (isObject(v) && Object.hasOwn(v, step.prop)) {
          const tv = v[step.prop];
          if (typeof tv === "string") {
            const branches = step.table.get(tv);
            if (branches) for (let j = 0; j < branches.length; j++) branches[j](v, p, errs, float, floats);
          }
        } else {
          for (let j = 0; j < step.all.length; j++) step.all[j](v, p, errs, float, floats);
        }
      } else {
        step.fn(v, p, errs, float, floats);
      }
    }
    if (ifFn) {
      const e: string[] = [];
      ifFn(v, p, e, float, floats);
      if (!e.length && thenFn) thenFn(v, p, errs, float, floats);
    }
  };
}

let COMPILED_V2: Validator | null = null;

/** Error strings of a tracekit.event.v2 event (empty when valid); `floats` from strictParse. */
export function validateEvent(event: unknown, floats: Floats): string[] {
  if (!COMPILED_V2) COMPILED_V2 = compileSchema(SCHEMA, SCHEMA, "event");
  const errs: string[] = [];
  COMPILED_V2(event, "event", errs, false, floats);
  return errs;
}

/** Reference interpreted validation of a tracekit.event.v2 event (for parity tests). */
export function validateEventRef(event: unknown, floats: Floats): string[] {
  const errs: string[] = [];
  checkSchema(event, SCHEMA, SCHEMA, "event", errs, false, floats);
  return errs;
}
