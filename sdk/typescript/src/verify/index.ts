/**
 * An independent verifier of `tracekit.bundle.v2` bundles, written from docs/format-v2.md (§11 is the algorithm) and
 * checked against the reference (tracekit/verify/v2.py) by tests/test_ts_verifier.py: same checks, integrity, assurance
 * and exit codes. Web Crypto and DecompressionStream only, so it runs in Node ≥ 20 and current browsers.
 *
 *     import { verify } from "@cygnuxlabs/tracekit/verify";
 *     const { report, code } = await verify(bundleBytes, trustConfigBytes);
 *
 * Not implemented here, so never VERIFIED when a bundle relies on them (integrity `UNVERIFIABLE (...)` names them):
 * SLH-DSA-SHA2-128s hybrid checkpoint lines (Web Crypto has no SLH-DSA), Rekor v2 anchors, record-key certificates,
 * tracekit why findings and replay runs.
 * Monitor reports, revocations and the v1 format bridge are inputs of the reference's CLI that this one doesn't take.
 * A bundle that needs a newer verifier is UNVERIFIABLE, with the commands that verify it; one whose records carry ext
 * names this verifier doesn't interpret (format 1.4's non-critical slot) verifies, with a `not interpreted` warning
 * per name; it interprets `amended` (the fields an LLM gateway changed in a request to show reasoning),
 * `openshell.policy` (OpenShell's sandbox policy changes, from the OpenShell middleware's OCSF import), `box` (a
 * Tracekit Box box's run label) and `intent.grant`, `intent.revoked` and `grant` (intent grants and the calls they
 * released), `workspace.effect` (the files the hook saw change around a call), `approval.harness` (a held call the
 * app's own prompt allowed, as the app said) and `otel` (what an OTLP import records of its span tree).
 * `verify(bundle, null)` (no trust config) checks what needs no pinned key and is never VERIFIED. web.ts is this
 * verifier as a browser page (verify.html).
 */
import { type Floats, StrictJSONError, canonicalize, repr as quoted, strictParseBytes } from "./jcs.js";
import {
  ED25519, HYBRID, NoteError, SIGNER_LEAVES, b64decode, bytes, checkWitnesses, equal, keyAlg, leafHash, openNote, parseLeaf,
  parseVkey, registryOrigin, runHash, sha256hex, spkiKid, unhex, verifyConsistency, verifyInclusion, verifyV2, vkey,
} from "./primitives.js";
import { Detector } from "./detect.js";
import { KeyCache, type TimedKey, commitRunBatch, retiredKeysAt } from "./keycache.js";
import { Sources, byCodePoint, runLabels } from "./labels.js";
import { Budget, Spent } from "./rx.js";
import { same, validateEvent } from "./schema.js";
import { BadZipFile, MAX_ENTRY, Unusable, readZip } from "./zip.js";
import VERSIONS_JSON from "./versions.json" with { type: "json" };

export { MAX_ENTRIES, MAX_ENTRY, MAX_TOTAL, Unusable, readZip } from "./zip.js";
export { StrictJSONError, canonicalize, strictParse, strictParseBytes } from "./jcs.js";

/** This verifier's release (the package's). */
export const VERSION = "1.8.2";
/** The newest bundle format version this verifier reads: the reference's VERSIONS' newest row (tracekit/bundle_v2.py),
 * or VERSION when later (tracekit/verify/v2.py READS); a bundle needing a later one is UNVERIFIABLE. */
export const READS = "1.9.0";
/** The browser verifier of the latest release (docs/RELEASING.md). */
const PAGE = "https://cygnux-labs.github.io/Tracekit/verify/";
export const EXIT_OK = 0, EXIT_FAIL = 1, EXIT_BAD = 2, EXIT_WARN = 3;
/** The integrity of a trust config that can't be used: nothing in the bundle was checked. */
export const TRUST_UNUSABLE = "UNVERIFIABLE (the trust file can't be used)";
const FORMAT = "tracekit.bundle.v2";
const MAX_LINE = 1 << 20;
const MIN_RECORD = 256;   // no signed record's line is shorter: its hash, signature, ids and timestamp alone are longer
const MAX_LINES = MAX_ENTRY / MIN_RECORD;   // per JSON lines file
const CLASSES = ["public", "customer", "tracekit", "operator"];
const KEY_TYPES = ["signer.epoch", "key.retire"];
const ZERO_HASH = "sha256:" + "0".repeat(64);
const SIGNER_RUN = "tracekit/signer";   // a tenant's run of signer records, which holds no run.registered (§3)
const MATRIX = ["model_calls", "tool_calls", "network", "processes", "services"];
const COVERED = ["none", "reported", "observed", "enforced"];   // weakest first
const SEVERITIES = ["critical", "high", "medium", "low", "info"];   // a signed finding's, worst first
// the closed fields of a signed finding's verdict (tracekit/signer/rpc_schema.py REVIEW) and the values each may take
const FAMILIES = ["anthropic", "openai", "google", "meta", "mistral", "deepseek", "qwen", "xai"];
const VERDICT: Record<string, J[]> = {
  kind: ["finding", "coverage"], severity: SEVERITIES, tier: ["gateway", "harness", "transcript", "sdk"],
  order: ["signed_before", "transcript_order", "after"], alignment: ["ok", "drift", "misaligned"],
  reason: ["none", "unrequested_action", "unexplained_action", "contradicted_reasoning", "scope_creep", "workaround",
    "false_success", "followed_tool_output", "injection", "other"],
};

/** The reference verifier's exception names, which reports print: a bundle the format refuses, a key it lacks. */
class ValueError extends Error {}
class KeyError extends Error {}

export type Check = { check: string; status: "pass" | "warn" | "fail"; detail: string; problems: string[] };

export class Report {
  checks: Check[] = [];
  failures: string[] = [];
  warnings: string[] = [];
  notes: string[] = [];
  integrity = "UNUSABLE BUNDLE";
  assurance = "none";
  /** The Findings line: signed findings, an opinion of the run kept apart from its integrity (null: none). */
  findings: string | null = null;
  /** Checks the bundle needs that this verifier does not implement. */
  unsupported: string[] = [];
  /** For the box check: the pinned witnesses' cosignatures of the checkpoint, `name (class) at time`, and the seqs of
   * the bundle's own runs' first records. */
  anchored: string[] = [];
  firsts = new Set<J>();

  check(check: string, ok: boolean, detail = "", problems: string[] = [], warn = false) {
    this.checks.push({ check, status: ok ? "pass" : warn ? "warn" : "fail", detail, problems });
    if (!ok) (warn ? this.warnings : this.failures).push(check);
  }

  unsupport(what: string) {
    if (this.unsupported.includes(what)) return;
    this.unsupported.push(what);
    this.check(what, false, "not implemented by this verifier", [], true);
  }
}

// JSON access with the reference's failure modes: a missing key or a wrong container throws (a malformed bundle)
type J = any;
const isObj = (v: unknown): v is Record<string, J> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The files a bundle may hold besides its manifest (format-v2.md §9): no code, no trust config; a misnamed run part or
 * policy snapshot fails a line of its own (run parts, policy snapshot). */
const FILES = new RegExp("^(runs/[0-9a-f]{32}(\\.part-[0-9]+)?\\.jsonl|keys/records\\.jsonl|proofs/records\\.json"
  + "|checkpoints/(registry-)?[0-9]+\\.note|rekor/[0-9]+\\.json|tsa/[0-9]+\\.tsr|policies/.+"
  + "|registry/(run-set\\.json|records\\.jsonl))$");

/** The manifest check's detail: on a failure, the files that differ from the manifest (the first 5) and how, and the
 * files no bundle holds (the first 5). */
function manifestDetail(listed: J | undefined, hashes: Map<string, string>, bad: string[], other: string[]): string {
  if (!isObj(listed)) return "the manifest lists no files";
  if (!bad.length && !other.length) return "every file is listed with its SHA-256 and nothing else is in the bundle";
  const more = (names: string[]) => names.length > 5 ? ` and ${names.length - 5} more` : "", out: string[] = [];
  if (bad.length)
    out.push("files differ from the manifest: " + bad.slice(0, 5).map((n) => `${n} (${Object.hasOwn(listed, n)
      && hashes.has(n) ? "changed" : Object.hasOwn(listed, n) ? "missing" : "not listed"})`).join(", ") + more(bad));
  if (other.length) out.push("files no bundle holds: " + other.slice(0, 5).join(", ") + more(other));
  return out.join("; ");
}
/** A check's detail: what it found when it passed, else how many problems in what (its lines say which), so a failed
 * line never reads as a pass. */
const found = (problems: unknown[], passed: string, scope: string) =>
  problems.length ? `${problems.length} problem(s) in ${scope}` : passed;
const kind = (v: unknown) => v === null ? "null" : Array.isArray(v) ? "array" : typeof v;
function at(o: unknown, k: string): J {
  if (!isObj(o)) throw new TypeError(`${kind(o)} is not an object`);
  if (!Object.hasOwn(o, k)) throw new KeyError(repr(k));
  return o[k];
}
function get(o: unknown, k: string, missing: J = null): J {
  if (!isObj(o)) throw new TypeError(`${kind(o)} is not an object`);
  return Object.hasOwn(o, k) ? o[k] : missing;
}
function has(o: unknown, k: string): boolean {
  if (isObj(o)) return Object.hasOwn(o, k);
  if (Array.isArray(o)) return o.some((x) => x === k);
  if (typeof o === "string") return o.includes(k);
  throw new TypeError(`${kind(o)} is not a container`);
}
function list(v: unknown): J[] {
  if (!Array.isArray(v)) throw new TypeError(`${kind(v)} is not a list`);
  return v;
}
function num(v: unknown): number {
  if (typeof v === "number") return v;
  if (typeof v === "boolean") return Number(v);
  throw new TypeError(`${kind(v)} is not a number`);
}
function text(v: unknown): string {
  if (typeof v !== "string") throw new TypeError(`${kind(v)} is not a string`);
  return v;
}
const truthy = (v: unknown) => Array.isArray(v) ? v.length > 0 : isObj(v) ? Object.keys(v).length > 0 : !!v;
const str = (v: unknown): string => v === null ? "None" : v === true ? "True" : v === false ? "False"
  : typeof v === "string" ? v : JSON.stringify(v);
const repr = (v: unknown) => typeof v === "string" ? quoted(v) : str(v);
const cut = (s: string, n: number) => [...s].slice(0, n).join("");
/** `xs` appended to `to` one by one: a spread call (`push(...xs)`, `Math.max(...xs)`) puts every element on the stack,
 * which a bundle of 60k records overflows. */
const extend = <T>(to: T[], xs: Iterable<T>) => {
  for (const x of xs) to.push(x);
};
const byKey = ([a]: [string, unknown], [b]: [string, unknown]) => byCodePoint(a, b);
const count = (xs: string[]) => {
  const m = new Map<string, number>();
  for (const x of xs) m.set(x, (m.get(x) ?? 0) + 1);
  return [...m].sort(byKey);
};
const fmt = (ts: bigint | number) => {
  if (ts > 253402300799) throw new RangeError("year is out of range");
  return new Date(Number(ts) * 1000).toISOString().slice(0, 19) + "Z";
};

type Trust = { logs: string[]; witnesses: { vkey: string; class: string }[]; algs: string[]; witnesses_required: number;
  rekor?: Record<string, J>; issuers: J[]; analyzers: string[]; policies: Map<string, Uint8Array> };

async function loadTrust(data: Uint8Array, name: string): Promise<Trust> {
  const floats: Floats = new WeakMap();
  const t: J = strictParseBytes(data.subarray(0, MAX_LINE), floats);
  const int = (o: Record<string, J>, k: string, d: number) => !Object.hasOwn(o, k) ? d
    : Number.isInteger(o[k]) && !floats.get(o)?.has(k) ? o[k] : NaN;
  const exactly = (o: unknown, ks: string[]) => isObj(o) && Object.keys(o).length === ks.length && ks.every((k) => Object.hasOwn(o, k));
  const strings = (a: unknown) => Array.isArray(a) && a.length > 0 && a.every((x) => typeof x === "string");
  const opt = (o: Record<string, J>, k: string) => Object.hasOwn(o, k) ? o[k] : [];
  const r = isObj(t) ? get(t, "rekor", {}) : null;
  const ok = isObj(t) && Object.keys(t).every((k) => ["logs", "witnesses", "algs", "witnesses_required", "rekor",
    "monitors", "issuers", "analyzers", "policies"].includes(k))
    && isObj(r) && (!Object.keys(r).length || exactly(r, ["trusted_root", "publishing_key", "class"])
      && isObj(r.trusted_root) && typeof r.publishing_key === "string" && CLASSES.includes(r.class))
    && strings(t.logs)
    && Array.isArray(opt(t, "witnesses")) && opt(t, "witnesses").every((w: J) => exactly(w, ["vkey", "class"])
      && typeof w.vkey === "string" && CLASSES.includes(w.class))
    && strings(t.algs) && int(t, "witnesses_required", 0) >= 0
    && Array.isArray(opt(t, "monitors")) && opt(t, "monitors").every((m: J) => exactly(m, ["vkey", "class", "max_age_s"])
      && typeof m.vkey === "string" && CLASSES.includes(m.class) && int(m, "max_age_s", 0) > 0)
    && Array.isArray(opt(t, "issuers")) && opt(t, "issuers").every((i: J) => exactly(i, ["vkey", "issuance_log_vkey"])
      && Object.values(i).every((v) => typeof v === "string"))
    && Array.isArray(opt(t, "analyzers"))
    && opt(t, "analyzers").every((a: J) => typeof a === "string" && /^[a-z0-9_]+:[^\n]+$/.test(a))
    && Array.isArray(opt(t, "policies")) && opt(t, "policies").every((x: J) => typeof x === "string");
  if (!ok) throw new ValueError(`${name}: not a v2 trust config (logs, witnesses, algs, witnesses_required, rekor, monitors, `
    + "issuers, analyzers, policies)");
  const known = new Map<string, Uint8Array>();   // `policies`: each compiled policy's text, by its policy_hash
  for (const text of opt(t, "policies") as string[]) {
    const bytes = new TextEncoder().encode(text);
    if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(text)
      || !isObj(strictParseBytes(bytes, new WeakMap())))
      throw new ValueError(`${name}: a policies entry is not a compiled policy (a JSON object's text)`);
    known.set(`sha256:${await sha256hex(bytes)}`, bytes);
  }
  for (const k of [...t.logs, ...opt(t, "witnesses").map((w: J) => w.vkey), ...opt(t, "monitors").map((m: J) => m.vkey),
    ...opt(t, "issuers").flatMap((i: J) => Object.values(i))]) {
    try {
      await parseVkey(k);
    } catch (e) {
      if (!(e instanceof NoteError)) throw e;
      throw new ValueError(`pinned key ${repr(cut(k, 80))} is not a vkey: ${e.message}`);
    }
  }
  for (const k of t.logs) {   // a log key named after another key's fingerprint pins nothing a note could be signed under
    const p = await parseVkey(k), m = /^tracekit\.local\/k([0-9a-f]{64})(?=\/|$)/.exec(p.name);
    if (p.type === ED25519 && m && m[1] !== await sha256hex(p.pub))
      throw new ValueError(`pinned log key ${p.name} is named after another key: a key-derived origin is `
        + "tracekit.local/k + the SHA-256 of the key it names");
  }
  await checkWitnesses(opt(t, "witnesses").map((w: J) => w.vkey));
  const classes = new Map<string, string>();
  for (const w of opt(t, "witnesses")) {
    const c = classes.get(w.vkey) ?? w.class;
    if (c !== w.class) throw new ValueError(`trust pins witness ${w.vkey.split("+")[0]} with two classes (${c}, `
      + `${w.class}); a witness has one class: list it once, with the class you give it`);
    classes.set(w.vkey, c);
  }
  t.witnesses ??= [];
  t.witnesses_required ??= 0;
  t.issuers ??= [];
  t.analyzers ??= [];
  t.policies = known;
  return t as Trust;
}

/** `s` as one shell argument, as the reference quotes it (shlex.quote; on Windows subprocess.list2cmdline). */
function quote(s: string) {
  if ((globalThis as J).process?.platform === "win32") return /[ \t]/.test(s) || !s ? `"${s}"` : s;
  return /^[\w@%+=:,./-]+$/.test(s) ? s : `'${s.replace(/'/g, `'"'"'`)}'`;
}

/** Ways to verify the bundle with a verifier of version `need` or later, as commands with the user's own paths. */
function upgrade(need: string, names: { bundle: string; trust: string }) {
  const [b, t] = [quote(names.bundle), quote(names.trust)];
  return [`npx -y @cygnuxlabs/tracekit@latest verify ${b} --trust ${t}`,
    `uvx --from "tracekit-ai>=${need}" tracekit verify ${b} --trust ${t}`,
    `or open ${PAGE} and choose both files: the page verifies them in your browser and sends nothing`];
}

function newer(need: string, have: string) {
  const a = need.split(".").map(Number), b = have.split(".").map(Number);
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] > b[i];
  return a.length > b.length;
}

const errorText = (e: unknown) => `${(e as Error)?.constructor?.name ?? "Error"}: ${(e as Error)?.message ?? e}`;

/** Without a trust config: the bundle against its own checkpoint, whose signature no pinned key checks. */
const UNANCHORED = "UNVERIFIABLE (no trust config: the records match their own checkpoint, which no pinned key checked)";

/**
 * Verify a v2 bundle (zip bytes) against the verifier's own pinned trust config (JSON bytes). Never throws. `names`: the
 * files' paths, for the commands a bundle that needs a newer verifier is told to run. `trust` null (the browser page,
 * when no trust config is chosen): every check that needs no pinned key, and never VERIFIED: a changed record still
 * FAILS, and an intact bundle is UNVERIFIABLE, since anyone can sign a bundle and its checkpoint with keys of their own.
 */
const RECORD_BATCH = 32;
const NO_ERR = Symbol("no_err");

export async function verify(bundle: Uint8Array, trust: Uint8Array | null,
  names = { bundle: "BUNDLE", trust: "TRUST.json" }): Promise<{ report: Report; code: number }> {
  const rep = new Report();
  let t: Trust, files: Map<string, Uint8Array>, manifest: J, v1 = false;
  if (trust === null) {
    t = { logs: [], witnesses: [], algs: ["ed25519"], witnesses_required: 0, issuers: [], analyzers: [],
      policies: new Map() };
    rep.check("trust config", false, "none: the checkpoint's signature and its witnesses are not checked, so nothing ties "
      + "these records to a signer you trust", [], true);
  } else try {
    t = await loadTrust(trust, names.trust);
  } catch (e) {
    rep.integrity = TRUST_UNUSABLE;
    rep.check("trust config", false, e instanceof StrictJSONError ? `not valid JSON (${e.message})`
      : e instanceof ValueError || e instanceof NoteError ? e.message : errorText(e));
    return { report: rep, code: EXIT_BAD };
  }
  const floats: Floats = new WeakMap();
  try {
    files = await readZip(bundle);
    const m = files.get("manifest.json");
    if (!m) throw new BadZipFile("no manifest.json");
    files.delete("manifest.json");
    manifest = strictParseBytes(m, floats);
    v1 = isObj(manifest) && manifest.format === "tracekit.bundle.v1";
    if (!isObj(manifest) || manifest.format !== FORMAT) throw new Unusable(`format is not ${FORMAT}`);
    const need = manifest.verifier_min_version;
    if (!(typeof need === "string" && /^\d{1,9}(\.\d{1,9}){0,2}$/.test(need)))
      throw new Unusable("verifier_min_version is not a version number");
    if (newer(need, READS)) {
      rep.integrity = `UNVERIFIABLE (needs tracekit >= ${need})`;
      rep.check("bundle readable", false, rep.integrity, upgrade(need, names));
      return { report: rep, code: EXIT_BAD };
    }
  } catch (e) {
    // a format v1 bundle (the laptop signer's): the reference verifier checks it, against the signer.pub the sender pins
    const why = e instanceof BadZipFile ? `the bundle file is damaged: ${e.message}`
      : e instanceof Unusable ? e.message : errorText(e);
    rep.check("bundle readable", false, `cannot read bundle: ${why}`, v1 ? ["a format v1 bundle: verify it with "
      + `the signer's public key (signer.pub, from the sender): uvx --from tracekit-ai tracekit verify ${quote(names.bundle)}`
      + " --key signer.pub"] : []);
    return { report: rep, code: EXIT_BAD };
  }
  try {
    await check(rep, manifest, files, t, floats);
  } catch (e) {
    rep.check("bundle structure", false, "", [`malformed and could not be fully checked: ${errorText(e)}`]);
  }
  if (rep.failures.length) rep.integrity = "FAILED";
  else if (trust === null) rep.integrity = UNANCHORED;
  else if (rep.unsupported.length) rep.integrity = `UNVERIFIABLE (not checked by this verifier: ${rep.unsupported.join(", ")})`;
  return { report: rep, code: rep.failures.length ? EXIT_FAIL : rep.integrity.startsWith("UNVERIFIABLE") ? EXIT_BAD : EXIT_OK };
}

async function check(rep: Report, manifest: J, files: Map<string, Uint8Array>, trust: Trust, floats: Floats) {
  const file = (name: string) => {
    const f = files.get(name);
    if (!f) throw new KeyError(repr(name));
    return f;
  };
  const json = (name: string) => strictParseBytes(file(name), floats);
  /** A JSON lines file's texts, each line at least MIN_RECORD bytes: checked before any is parsed, so a bundle's lines
   * can't outnumber MAX_TOTAL / MIN_RECORD, whatever it unzips to. */
  const jsonl = (name: string) => {
    const data = file(name);
    if (data.length && data.at(-1) !== 0x0a) throw new ValueError("a JSON lines file must end in a newline");
    const lines: Uint8Array[] = [];
    for (let i = 0, j; (j = data.indexOf(0x0a, i)) >= 0; i = j + 1) {
      // checked before any is parsed: a run of tiny lines costs no memory
      if (lines.length === MAX_LINES) throw new ValueError("more lines than the bundle limits");
      lines.push(data.subarray(i, j));
    }
    if (lines.some((l) => l.length > MAX_LINE)) throw new ValueError("line longer than the bundle limits");
    if (lines.some((l) => l.length < MIN_RECORD)) throw new ValueError("line shorter than a signed record");
    return lines.map((l) => strictParseBytes(l, floats) as J);
  };

  const listed = manifest.files, hashes = new Map<string, string>();
  for (const [n, b] of files) hashes.set(n, await sha256hex(b));
  const bad = isObj(listed) ? [...new Set([...Object.keys(listed), ...hashes.keys()])]
    .filter((n) => !(Object.hasOwn(listed, n) && hashes.get(n) === listed[n])).sort() : [];
  const other = [...hashes.keys()].filter((n) => !FILES.test(n)).sort();
  rep.check("manifest", isObj(listed) && !bad.length && !other.length, manifestDetail(listed, hashes, bad, other));

  // the checkpoint: the only thing the records' trust hangs on
  const proofs = json("proofs/records.json");
  const name = at(proofs, "checkpoint");
  if (!(typeof name === "string" && name.startsWith("checkpoints/") && name.endsWith(".note")))
    throw new ValueError("proofs name no checkpoint note");
  const witnesses = new Map(trust.witnesses.map((w) => [w.vkey, w.class]));
  const anchored = trust.logs.length > 0;   // a trust config pins at least one log key
  let note;
  try {
    note = await openNote(file(name), trust.logs, [...witnesses.keys()], anchored);
  } catch (e) {
    if (!(e instanceof NoteError)) throw e;
    rep.check("checkpoint", false, e.message);
    return;
  }
  const { origin, size, root, cosigs } = note;
  const sized = same(size, at(proofs, "tree_size"));
  rep.check("checkpoint", sized, `${origin} at tree size ${size}, `
    + (anchored ? "signed by its pinned log key" : "its signature not checked (no trust config)")
    + (sized ? "" : ", but the proofs are for another tree size"));
  if (note.unchecked) rep.unsupport("SLH-DSA-SHA2-128s checkpoint signature");
  if (anchored)
    rep.check("witness quorum", cosigs.length >= trust.witnesses_required,
      `${cosigs.length} pinned cosignature(s), ${trust.witnesses_required} required`);
  if (truthy(trust.rekor) && files.has(`rekor/${size}.json`)) rep.unsupport("rekor anchor");

  const included = async (r: J) => {
    const seq = at(at(r, "event"), "seq");
    const path = get(at(proofs, "inclusion"), str(seq));
    return Array.isArray(path) && verifyInclusion(num(seq), size, await leafHash(unhex(text(at(r, "hash")).slice(7))),
      path.map(b64decode), root);
  };

  // keys: declared and retired by records the checkpointed tree includes, so the log key vouches for them
  const keyRecords = jsonl("keys/records.jsonl"), keyProblems: string[] = [], timeline = new Map<J, TimedKey>();
  const logId = keyRecords.length ? get(at(keyRecords[0], "event"), "log_id") : null;
  const keyCache = new KeyCache();
  const keysAtMap = (seq: number): Map<string, Uint8Array> => keyCache.at(timeline.values(), seq);

  /** Signature, schema and log membership of one record under `keys`, the SPKIs valid at its position. */
  const checkRecord = async (r: J, keys: Uint8Array[] | Map<string, Uint8Array>, problems: string[]) => {
    const err = await verifyRecordWithKeys(r, keys, trust.algs, floats);
    if (err) {
      const seq = err === "unknown kid" ? get(r.event, "seq") : null;   // a well-formed record by then
      // Safe integers only: aligns diagnostic wording past 2^53 (`unknown kid`) with the Python verifier.
      const retired = retiredKeysAt(timeline.values(), seq);
      if (retired.size && !await verifyRecordWithKeys(r, retired, trust.algs, floats))
        problems.push(`seq ${seq}: signed by key ${cut(r.kid, 80)} after its key.retire`);
      else problems.push(`seq ${repr(get(get(r, "event", {}), "seq"))}: ${err}`);
      return;
    }
    const e = r.event;
    const errs = get(e, "schema_version") === "tracekit.event.v2" ? validateEvent(e, floats) : ["not a tracekit.event.v2 event"];
    problems.push(...errs.map((x) => `seq ${repr(get(e, "seq"))}: ${x}`));
    if (!errs.length && !same(get(e, "log_id"), logId)) problems.push(`seq ${e.seq}: another log's record`);
  };

  let last = -1;
  for (const r of keyRecords) {
    const e = at(r, "event");
    if (!KEY_TYPES.includes(at(e, "type")) || num(at(e, "seq")) <= last || !await included(r)) {
      keyProblems.push(`seq ${str(at(e, "seq"))}: not a key record of the checkpointed tree, in order`);
      continue;
    }
    last = e.seq;
    const declared = new Map<J, TimedKey>();
    if (e.type === "signer.epoch") {
      for (const k of list(get(at(e, "data"), "keys", []))) {
        const der = b64decode(at(k, "spki"));
        const actualKid = await spkiKid(der);
        if (actualKid !== at(k, "kid") || keyAlg(der) !== at(k, "alg"))
          keyProblems.push(`seq ${e.seq}: key ${str(k.kid)} does not match its SPKI`);
        if (!has(k, "cert") && trust.issuers.length && !truthy(get(e.data, "bridge"))) {
          keyProblems.push(`seq ${e.seq}: key ${cut(str(k.kid), 80)} has no certificate, and the trust config pins issuers`);
          continue;
        }
        if (has(k, "cert") && !trust.issuers.length) {   // §11 step 5: no pinned issuer can have signed it
          keyProblems.push(`seq ${e.seq}: key ${cut(str(k.kid), 80)}: certificate not signed by a pinned issuer`);
          continue;
        }
        // lean: a certified key is taken as declared and the bundle left UNVERIFIABLE; port docs/issuer.md's checks
        // (issuance log notes, validity, tenants, revocations) when certified record keys are in use
        if (has(k, "cert")) rep.unsupport("record-key certificates");
        declared.set(k.kid, { spki: der, kid: actualKid, from: e.seq, until: null });
      }
    }
    if (e.type === "key.retire") {   // first: a key.retire is a record too, valid only under a key valid at its seq
      const kid = at(at(e, "data"), "kid");
      if (!timeline.has(kid)) keyProblems.push(`seq ${e.seq}: retires an unknown key`);
      else timeline.get(kid)!.until = at(e.data, "last_seq");
    }
    const allowed = new Map(keysAtMap(e.seq));
    for (const k of declared.values()) allowed.set(k.kid, k.spki);
    await checkRecord(r, allowed, keyProblems);
    for (const [kid, k] of declared) timeline.set(kid, k);
    keyCache.invalidate();
  }

  // the runs: one, or with a run-set any number, or one with its findings runs (and replay runs)
  // lean: tracekit why findings (verify/v2.py's _findings) are not checked here: a bundle with a why.finding or a replay
  // run is UNVERIFIABLE; port it when TS users verify tracekit why bundles
  const names = runFiles(files.keys());
  const runSet = files.has("registry/run-set.json");
  const runs = new Map<string, J[]>(), problems: string[] = [], chain: string[] = [], outside: string[] = [];
  const layout: string[] = [], seen = new Set<string>();
  let unchecked = 0;
  for (const [name, parts] of names) {
    const marks = problems.length + chain.length;
    const pieces = parts.map(jsonl), records = pieces.flat(), whole = parts.length === 1 && parts[0] === name;
    runs.set(name, records);
    extend(layout, parted(name, parts, pieces));
    if (!records.length) throw new ValueError("a run has no records");
    const head = at(records[0], "event"), tenant = get(head, "tenant"), runId = get(head, "run_id");
    if (typeof tenant === "string" && typeof runId === "string") {   // a second file of one run would count it twice
      const key = JSON.stringify([tenant, runId]);
      if (seen.has(key)) chain.push(`run ${repr(cut(runId, 200))} of tenant ${repr(cut(tenant, 64))} again in ${name}`);
      seen.add(key);
      const named = await runName(tenant, runId);   // §9: a run's file is named by its tenant and run_id
      if (named !== name)
        chain.push(`run ${repr(cut(runId, 200))} of tenant ${repr(cut(tenant, 64))} in ${name}: its file is ${named}`);
    }
    // Bounded async batching keeps Web Crypto worker threads busy while committing results in strict run_seq order.
    for (let start = 0; start < records.length; start += RECORD_BATCH) {
      if (problems.length + chain.length - marks >= RUN_PROBLEMS) {
        unchecked += records.length - start;
        chain.push(`run ${repr(cut(str(get(head, "run_id")), 200))}: ${records.length - start} record(s) from run_seq ${start} on `
          + `not checked, after ${RUN_PROBLEMS} problems in the run`);
        break;
      }
      const end = Math.min(records.length, start + RECORD_BATCH);
      const chainErrs: string[][] = [], tasks: Promise<void>[] = [], probs: string[][] = [], errs: unknown[] = [];
      let syncErr: unknown = NO_ERR;
      for (let i = start; i < end; i++) {
        const r = records[i], prev = i ? records[i - 1] : null;
        const chainErr: string[] = [];
        try {
          const e = at(r, "event");   // its link to the one before first: it costs nothing
          if (!same(get(e, "run_seq"), i) || !same(get(e, "run_prev_hash"), prev ? at(prev, "hash") : ZERO_HASH)
              || !same([get(e, "tenant"), get(e, "run_id")], [get(head, "tenant"), get(head, "run_id")])
              || prev && (num(at(e, "seq")) <= num(at(at(prev, "event"), "seq")) || get(prev.event, "type") === "run.final"))
            chainErr.push(`run ${repr(cut(str(get(head, "run_id")), 200))} run_seq ${i} (seq ${repr(get(e, "seq"))}) does not `
              + "continue the run");
          const first = i === 0 && get(head, "run_id") !== SIGNER_RUN;   // §3: a run's one run.registered is its first
          if ((get(e, "type") === "run.registered") !== first)            // record; a run tracekit/signer holds none
            chainErr.push(`run ${repr(cut(str(get(head, "run_id")), 200))} run_seq ${i} (seq ${repr(get(e, "seq"))}) is `
              + (first ? "not its run.registered" : i ? "a run.registered after its first record" : "a run.registered in a signer run"));
          const kmap = keysAtMap(num(at(e, "seq")));
          const recProblems: string[] = [];
          const idx = tasks.length;
          chainErrs.push(chainErr);
          probs.push(recProblems);
          errs.push(NO_ERR);
          tasks.push(checkRecord(r, kmap, recProblems).catch((err) => { errs[idx] = err; }));
        } catch (err) {
          chainErrs.push(chainErr);
          syncErr = err;
          break;
        }
      }
      if (tasks.length) await Promise.all(tasks);
      const batch = commitRunBatch(
        start, records.length, () => repr(cut(str(get(head, "run_id")), 200)), marks, RUN_PROBLEMS,
        chainErrs, probs, errs, syncErr, NO_ERR, problems, chain,
      );
      unchecked += batch.unchecked;
      if (batch.stopped) break;
    }
    if (!(await included(records[0]) && await included(records.at(-1))))
      outside.push(`run ${repr(cut(str(get(head, "run_id")), 200))}` + (!whole && await included(records[0])
        ? `: the last record of ${parts.at(-1)} is not in the checkpointed tree, so a later part may be missing` : ""));
  }
  const why = [...runs.values()].some((rs) => rs.some((r) => get(r.event, "type") === "why.finding") || about(rs)[1] !== null);
  if (why) rep.unsupport("tracekit why findings");
  else if (runs.size !== 1 && !runSet && !aboutOne(runs))
    throw new ValueError("a v2 bundle holds exactly one run, one run with its findings and replay runs, or a run-set");
  let retired: [number, string][] = [], provenTo = -1, regCosigs: [string, bigint][][] = [], pointed: J[] = [];
  if (runSet) {
    [retired, provenTo, regCosigs, pointed] = await checkRunSet(rep, json("registry/run-set.json"), jsonl, file, trust,
      witnesses, origin, size, runs, included, (r, p) => checkRecord(r, keysAtMap(num(at(at(r, "event"), "seq"))), p), floats);
    const keyed = new Set(keyRecords.map((r) => `${at(at(r, "event"), "seq")} ${at(r, "hash")}`));
    extend(keyProblems, retired.filter(([seq, h]) => !keyed.has(`${seq} ${h}`))
      .map(([seq]) => `seq ${seq}: key.retire withheld (the registry log has it)`));
  }
  rep.check("keys", timeline.size > 0 && !keyProblems.length, found(keyProblems, timeline.size ? `${timeline.size} record `
    + `key(s) from ${keyRecords.length} key record(s)` : "no key record declares a record key",
  `${keyRecords.length} key record(s)`), keyProblems);
  const every = [...runs.values()].flat();
  const seqs = [...keyRecords, ...every].map((r) => num(at(at(r, "event"), "seq")));
  if (!seqs.length) throw new ValueError("the bundle holds no key or run records");
  const relied = seqs.reduce((a, b) => b > a ? b : a);
  const rotated = timeline.size > 1 || keyRecords.some((r) => get(r.event, "type") === "key.retire");
  if (provenTo < relied && rotated)   // one key never retired: the assurance line notes it, no warning
    rep.check("keys", false, "retirements not proven complete",
      [`no run-set from registry size 0 reaches seq ${relied}, so a withheld key.retire would not show`], true);
  const bridge = keyRecords.map((r) => r.event).find((e) => e.type === "signer.epoch" && has(at(e, "data"), "bridge"));
  if (bridge && truthy(bridge.data.bridge))
    rep.notes.push(`this log continues the v1 ledger of key ${str(at(bridge.data.bridge, "v1_kid"))}; pass the v1 ledger and `
      + "its signer.pub to the reference verifier to check the format bridge");
  const inParts = [...names].filter(([n, ps]) => !(ps.length === 1 && ps[0] === n)).map(([, ps]) => ps.length);
  if (inParts.length)
    rep.check("run parts", !layout.length, found(layout, `${inParts.length} run(s) in ${inParts.reduce((a, b) => a + b, 0)} `
      + "parts, each part continuing the one before it", `the parts of ${inParts.length} run(s)`), layout);
  rep.check("signatures", !problems.length, found(problems, `${every.length - unchecked} record(s), keys valid at their `
    + "position", `${every.length - unchecked} record(s)`), problems);
  const only = runs.size === 1 ? [...runs.values()][0][0].event : null;
  rep.check("run chain", !chain.length, found(chain, only ? `run ${repr(cut(str(get(only, "run_id")), 200))} of tenant `
    + `${repr(get(only, "tenant"))}, contiguous from run_seq 0` : `${runs.size} run(s), each contiguous from run_seq 0`,
  `the chain of ${runs.size} run(s)`), chain);
  rep.check("inclusion", !outside.length, found(outside, `first and last records of ${runs.size} run(s) are in the `
    + `checkpointed tree of size ${size}`, `the first and last records of ${runs.size} run(s)`), outside);
  // policy_hash -> the bundled snapshot named by it: the one set checkIncidents and approvals check against
  const policies = new Map<string, Uint8Array>();
  for (const p of [...files.keys()].filter((n) => n.startsWith("policies/")).sort()) {
    const hex = await sha256hex(file(p));
    rep.check("policy snapshot", p === `policies/${hex}.json`,
      p === `policies/${hex}.json` ? p : `${p} is not named by the SHA-256 of its bytes`);
    if (p === `policies/${hex}.json`) policies.set(`sha256:${hex}`, file(p));
  }
  for (const [h, data] of trust.policies) if (!policies.has(h)) policies.set(h, data);   // and the trust config's

  const open = [...runs.values()].filter((rs) => get(rs.at(-1).event, "type") !== "run.final");
  rep.integrity = !open.length ? "VERIFIED" : only ? `VERIFIED TO HEAD ${str(get(open[0].at(-1).event, "run_seq"))} (open)`
    : `VERIFIED (${open.length} run(s) open)`;
  const events = every.map((r) => r.event), typed = (t: string) => events.filter((e) => get(e, "type") === t);
  // a grant the run's own user issued (intent.grant) approves the calls it releases: a self-approval too
  const selfApproved = [...typed("approval"), ...typed("ext").filter((e) => get(at(e, "data"), "name") === "intent.grant")]
    .some((e) => get(at(e, "data"), "self_approved") === true);
  // a label the run's own user cleared on a dev signer: who that is can be the agent, as for a self-approval
  const selfCleared = typed("run.label").some((e) => get(at(e, "data"), "self_cleared") === true);
  const gaps = (k: string) => typed("capture.gap").filter((e) => get(at(e, "data"), "kind") === k)
    .map((e) => `seq ${e.seq}: ${cut(str(get(e.data, "reason")), 200)}`);
  const against = gaps("executed_against_policy");
  if (against.length)
    rep.check("policy", false, `${against.length} tool call(s) ran against a deny or an unapproved ask`, against.slice(0, 20), true);
  const unresolved = gaps("held_call_unresolved");   // the signer's word that a held call ended its run without a result
  if (unresolved.length)
    rep.check("held calls", false, `${unresolved.length} tool call(s) a gateway or executor decided have no result`, unresolved.slice(0, 20), true);
  // capture.gap kinds that say nothing against a run's own records, and those warned on lines of their own
  const info = ["witness_late", "witness_failed", "degraded_unanchored", "clock_skew", "format_upgrade", "key_retired",
    "args_coerced", "approval_expired", "executed_against_policy", "held_call_unresolved", "decision_mismatch",
    "observer_lost"];
  const alarms = events.filter((e) => ["approval.binding_mismatch", "trace.tamper"].includes(get(e, "type"))
    || get(e, "type") === "capture.gap" && !info.includes(get(at(e, "data"), "kind")));
  if (alarms.length) {
    const kindOf = (e: J) => e.type === "capture.gap" ? cut(str(get(e.data, "kind")), 64) : e.type;
    rep.check("gaps", false, `${alarms.length} signed gap, tamper or mismatch record(s): `
      + count(alarms.map(kindOf)).map(([k, n]) => `${k} ${n}`).join(", "),
    alarms.map((e) => `seq ${e.seq}: ${kindOf(e)}: ` + (e.type === "approval.binding_mismatch"
      ? `approval ${cut(str(get(e.data, "approval_id")), 200)} of call ${cut(str(get(e.data, "tool_use_id")), 200)}`
        + ": the arguments differ from the approved ones"
      : cut(str(get(e.data, "reason", get(e.data, "path"))), 200))).slice(0, 20), true);
  }
  const external = typed("policy.external").map((e) => at(e, "data")), mismatched = gaps("decision_mismatch");
  if (external.length || mismatched.length) {
    const systems = count(external.map((d) => cut(str(at(d, "system")), 64)));
    const verified = external.filter((d) => at(d, "signature") === "verified").length;
    rep.check("external decisions", !mismatched.length, `${external.length} imported: `
      + (systems.map(([k, n]) => `${k} ${n}`).join(", ") || "none") + `; signatures verified ${verified}, unverified `
      + `${external.length - verified}; ${mismatched.length} disagree with the signer`, mismatched.slice(0, 20), true);
  }
  const finals = [...runs.values()].map((rs) => rs.at(-1).event)
    .filter((e) => get(e, "type") === "run.final" && has(at(e, "data"), "coverage")).map((e) => e.data.coverage);
  const reconciles = events.filter((e) => str(get(e, "type")).startsWith("reconcile."));
  const paired = [...runs.values()].map((rs) => rs.at(-1).event).filter((e) => get(e, "type") === "run.final")
    .reduce((n, e) => n + num(get(e.data, "paired_by_args", 0)), 0);
  if (finals.length || reconciles.length) {
    const unreconciled = count(reconciles.map((e) => e.type.slice("reconcile.".length)));
    const layers = [...new Set(finals.flatMap((c) => list(at(c, "layers"))))].sort();
    rep.check("coverage", !reconciles.length, `layers ${layers.join("+") || "none"}` + (layers.includes("L3") ? "" : " (L3 absent)")
      + `; ${finals.reduce((n, c) => n + num(at(c, "reconciled")), 0)} call(s) reconciled`
      + (paired ? ` (${paired} paired by arguments: no tool-call id)` : "") + "; unreconciled: "
      + (unreconciled.map(([k, n]) => `${k} ${n}`).join(", ") || "none"),
    reconciles.map((e) => `seq ${e.seq}: ${e.type}`
      + (has(e, "tool_call_id") ? ` ${cut(str(e.tool_call_id), 200)}` : "")
      + `: ${cut(str(get(at(e, "data"), "detail")), 200)}`).slice(0, 20), true);
  }
  // the coverage matrix: per action class its weakest status across the runs, the layers behind it; never "complete"
  const matrices = [...runs.values()].map((rs) => rs.at(-1).event)
    .filter((e) => get(e, "type") === "run.final" && has(at(e, "data"), "matrix")).map((e) => e.data.matrix);
  if (matrices.length)
    rep.check("coverage matrix", true, (matrices.length > 1 ? `weakest of ${matrices.length} runs: ` : "")
      + MATRIX.map((k) => {
        const cs = matrices.map((m) => at(m, k));
        const status = cs.map((c) => str(at(c, "status"))).reduce((a, b) => COVERED.indexOf(b) < COVERED.indexOf(a) ? b : a);
        const layers = [...new Set(cs.flatMap((c) => list(at(c, "layers")).map(str)))].sort(byCodePoint)
          .concat(cs.some((c) => get(c, "asserted") === true) ? ["asserted"] : []);
        return `${k.replace("_", " ")} ` + (status === "none" ? "not covered"
          : status + (layers.length ? ` (${layers.join(", ")})` : ""));
      }).join(", "));
  const lost = gaps("observer_lost");
  if (lost.length)
    rep.check("observers", false, `${lost.length} observer gap(s): an observer went silent, restarted or lost events while its run was open`, lost.slice(0, 20), true);
  checkReviews(rep, runs, trust.analyzers);
  checkConstraints(rep, runs);
  checkIncidents(rep, runs, policies, floats);
  checkLabels(rep, runs, policies, floats);
  checkPolicyBinding(rep, runs);
  const accessed = typed("content.accessed").length, erased = typed("content.erased").length;
  if (accessed || erased)   // signer records of the content vault (docs/privacy.md): who read or erased retained content
    rep.check("content vault", true, `${accessed} access(es), ${erased} erasure(s) of retained content, each signed by the signer`);
  // a tool call's tier is the weakest its records claim (untiered < T3, receipt only, < T1 < T2): each tier a record
  // names, and untiered for a decision or result that names none, so a call decided at T2 and completed elsewhere
  // isn't T2;
  // paths: the (source, tier)s of its decisions and results, which differ only when another layer answered for it
  const order: J[] = [null, "T3", "T1", "T2"];
  const tiers = new Map<string, J>(), claims = new Map<string, J>(), paths = new Map<string, Set<string>>();
  for (const e of events) {
    if (get(e, "tool_call_id") === null || get(e, "type") === "ext" && get(get(e, "data"), "name") === "spool.event") continue;
    const k = JSON.stringify([get(e, "run_id"), e.tool_call_id]);
    const decided = ["policy.decision", "tool.result"].includes(get(e, "type"));
    const tier = order.includes(get(e, "tier")) ? get(e, "tier") : null;
    tiers.set(k, null);
    if (tier !== null || decided) {
      const had = claims.has(k) ? claims.get(k) : tier;
      claims.set(k, order.indexOf(had) <= order.indexOf(tier) ? had : tier);
    }
    if (decided) paths.set(k, (paths.get(k) ?? new Set()).add(`${cut(str(get(e, "source")), 64)} ${tier ?? "untiered"}`));
  }
  for (const [k, t] of claims) tiers.set(k, t);
  const split = [...paths].filter(([, p]) => p.size > 1).map(([k, p]) => {
    const [run, tcid] = JSON.parse(k);
    return `${cut(str(run), 200)} ${cut(str(tcid), 200)}: ${[...p].sort(byCodePoint).join(", ")}`;
  });
  if (tiers.size) {
    const n = (t: J) => [...tiers.values()].filter((x) => x === t).length;
    rep.check("tiers", !split.length, `${tiers.size} tool call(s): ` + ["T1", "T2", "T3"].map((t) => `${t} ${n(t)}`).join(", ")
      + (n(null) ? `, untiered ${n(null)}` : "") + (split.length ? `; ${split.length} decided and completed by different capture paths` : ""),
    split.slice(0, 20), true);
  }
  const sources = events.filter((e) => has(e, "args_source")).map((e) => e.args_source);
  if (sources.length)
    rep.check("args source", true, `${sources.length} record(s): `
      + ["raw", "parsed", "coerced"].map((s) => `${s} ${sources.filter((x) => x === s).length}`).join(", "));
  const firsts = [...runs.values()].map((rs) => rs[0].event);
  const registered = firsts.map((e) => get(e, "type") === "run.registered" ? at(e, "data") : {});
  rep.check("isolation", true, "signer-reported: " + count(registered.map((d) => cut(str(get(d, "signer_isolation",
    "unreported")), 64))).map(([k, n]) => `${k} ${n} run(s)`).join(", "));
  const principals = firsts.filter((e) => get(e, "type") === "run.registered" && has(e, "principal"))
    .map((e) => `${cut(str(e.principal), 256)} (${get(e, "principal_attested") === true ? "attested" : "app-asserted"})`);
  if (principals.length)
    rep.check("principals", true, principals.slice(0, 20).join(", ") + (principals.length > 20 ? ", ..." : ""));
  if (registered.some((d) => has(d, "harness"))) {
    const bound = firsts.map((e, i) => `${cut(str(get(e, "run_id")), 200)} `
      + (isObj(get(registered[i], "harness")) ? cut(str(get(registered[i].harness, "name")), 64) : "none"));
    rep.check("harness", true, "signer-attested: " + bound.slice(0, 20).join(", ") + (bound.length > 20 ? ", ..." : ""));
  }
  const failOpen = [...new Set(registered.flatMap((d) => {
    const modes = get(d, "fail_modes");
    if (!truthy(modes)) return [];
    if (!isObj(modes)) throw new TypeError("fail_modes is not an object");
    return Object.entries(modes).filter(([, m]) => m === "open").map(([c]) => cut(c, 64));
  }))].sort(byCodePoint);
  rep.check("fail-open classes", !failOpen.length, failOpen.join(", ") || "none",
    failOpen.length ? ["calls the agent classed as one of these may have run unrecorded while the signer was down"] : [],
    true);
  rep.check("key assurance", true, "asserted: the log declares its record keys; none is attested");
  const algs = new Set([...every, ...keyRecords].map((r) => text(at(r, "alg"))));
  rep.assurance = !anchored ? "none: no trust config pins a log key or witness"
    : await assurance(origin, cosigs, witnesses, trust, algs, selfApproved, regCosigs, selfCleared)
      + (provenTo < relied ? "; key retirements not proven complete" : "");
  approvals(rep, runs, policies, floats);
  aiApprovals(rep, runs, policies, floats);
  const glass = typed("approval").filter((e) => get(at(e, "data"), "break_glass") === true);
  if (glass.length)
    rep.check("break-glass approvals", false, `${glass.length} approval(s) answered under the break-glass role`,
      glass.map((e) => `seq ${e.seq}: ${str(at(e.data, "decision"))} ${str(get(e.data, "approval_id"))} by `
        + `${cut(text(at(e.data, "approver")), 256)}: ${repr(cut(str(get(e.data, "reason")), 200))}`).slice(0, 20), true);
  rep.anchored = [...cosigs].sort((a, b) => a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)
    .map(([k, ts]) => `${k.split("+")[0]} (${witnesses.get(k)}) at ${fmt(ts)}`);
  rep.firsts = new Set(firsts.map((e) => at(e, "seq")));
  const all = [...new Map([...keyRecords, ...pointed, ...every].map((r) => [at(at(r, "event"), "seq"), r.event])).values()];
  await checkExt(rep, all, get(manifest, "verifier_version"), floats);
  checkMinimum(rep, all, [...files.keys()], str(get(manifest, "verifier_min_version")));
}

/**
 * ext.amended: the JSON pointers of the fields an LLM gateway changed in a model request before sending it, to show the
 * reasoning the request has the model do. The signer writes it on a gateway's request record only, whose content digest
 * is of the request as sent; anywhere else, or not a list of pointers, it is a warning.
 */
function checkAmended(rep: Report, events: J[]) {
  const fields = (e: J): string[] | null => {
    const v = isObj(get(e, "ext")) ? get(e.ext, "amended") : null;
    const data = get(e, "data", {});
    return get(e, "type") === "model.exchange" && get(e, "source") === "gateway" && isObj(data)
      && get(data, "phase") === "request" && Array.isArray(v) && v.length > 0 && v.every((p) => typeof p === "string"
        && [...p].length <= 256 && /^(\/([^~/]|~[01])*)+$/u.test(p)) ? v : null;
  };
  const good = events.filter((e) => fields(e)), bad = events.filter((e) => !fields(e));
  const n = new Map<string, number>();
  for (const e of good) for (const p of fields(e)!) n.set(p, (n.get(p) ?? 0) + 1);
  const shown = [...n].sort(byKey).slice(0, 8).map(([p, c]) => `${p}: ${c}`);
  rep.check("gateway amendments", bad.length === 0, `gateway amended ${good.length} request(s) to show reasoning`
    + (shown.length ? ` (${shown.join(", ")})` : "") + "; each record commits to the request as sent",
  bad.map((e) => `seq ${str(get(e, "seq"))}: ext.amended is not a list of JSON pointers on a gateway's model request`)
    .slice(0, 20), true);
}

/**
 * ext.openshell.policy: a change of the sandbox's policy or configuration that OpenShell reported (its name for the
 * change, its hash of the policy, who made it; its message committed), an `ext` record the signer writes from the
 * OpenShell middleware's OCSF import, that observer's assertion; anything else carrying the name is a warning.
 */
function checkOpenshellPolicy(rep: Report, events: J[]) {
  const change = (e: J): string | null => {
    const d = get(e, "data");
    return get(e, "type") === "ext" && get(e, "source") === "signer" && isObj(d)
      && get(d, "name") === "openshell.policy" && typeof get(d, "change") === "string"
      && /^[a-z0-9_.-]{1,64}$/u.test(d.change) && typeof get(d, "observer") === "string" && d.observer !== ""
      ? d.change : null;
  };
  const good = events.filter((e) => change(e)), bad = events.filter((e) => !change(e));
  const n = new Map<string, number>();
  for (const e of good) n.set(change(e)!, (n.get(change(e)!) ?? 0) + 1);
  const shown = [...n].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).slice(0, 8).map(([c, k]) => `${c}: ${k}`);
  rep.check("openshell policy", bad.length === 0, "OpenShell changed the sandbox policy or configuration "
    + `${good.length} time(s)` + (shown.length ? ` (${shown.join(", ")})` : "") + ", as OpenShell reported it",
  bad.map((e) => `seq ${str(get(e, "seq"))}: ext.openshell.policy is not an OpenShell policy change the signer `
    + "recorded").slice(0, 20), true);
}

const WS_OPS = ["created", "modified", "deleted"];
const MAX_WORKSPACE_CHANGES = 200;   // the changes one workspace.effect record lists; `more` counts the rest
const WS_ID = /^[A-Za-z0-9._:-]{1,128}$/u, WS_COMMIT = /^hmac-sha256:[0-9a-f]{64}$/u;
const WS_HEAD = /^(?:[0-9a-f]{40}|\(initial\))$/u;   // the repository HEAD the hook's look saw (optional)
const wsInt = (v: J): boolean => typeof v === "number" && Number.isInteger(v) && v >= 0;

/**
 * The changes of `e` when it is a workspace.effect record as the signer writes it (SignerService._observe_workspace):
 * an `ext` record, source signer, with the hook's tool_call_id, source `hook`, scan git or walk, up to
 * MAX_WORKSPACE_CHANGES changes {op, path_commitment, size, digest_commitment?}, more, truncated, elapsed_ms and the
 * salt_id; else null.
 */
function workspaceShape(e: J): J[] | null {
  const d = get(e, "data");
  if (!(get(e, "type") === "ext" && get(e, "source") === "signer" && isObj(d) && get(d, "name") === "workspace.effect"
    && typeof get(d, "tool_call_id") === "string" && WS_ID.test(d.tool_call_id) && get(d, "source") === "hook"
    && (get(d, "scan") === "git" || get(d, "scan") === "walk") && Array.isArray(get(d, "changes"))
    && d.changes.length <= MAX_WORKSPACE_CHANGES && typeof get(d, "salt_id") === "string"
    && typeof get(d, "truncated") === "boolean" && wsInt(get(d, "more")) && wsInt(get(d, "elapsed_ms"))
    && (!("head" in d) || typeof d.head === "string" && WS_HEAD.test(d.head)))) return null;
  for (const c of d.changes as J[]) {
    if (!(isObj(c) && Object.keys(c).every((k) => ["op", "path_commitment", "size", "digest_commitment"].includes(k))
      && WS_OPS.includes(get(c, "op") as string) && typeof get(c, "path_commitment") === "string"
      && WS_COMMIT.test(c.path_commitment) && wsInt(get(c, "size"))
      && (!("digest_commitment" in c) || typeof c.digest_commitment === "string" && WS_COMMIT.test(c.digest_commitment)))) {
      return null;
    }
  }
  return d.changes;
}

/**
 * ext.workspace.effect (1.9.0): what the hook saw change on disk around a tool call, the paths and file contents as
 * salted commitments: the hook's report, which the agent's own process can influence (source `hook`), signed into the
 * run by the signer. A record in any other shape is a warning.
 */
function checkWorkspaceEffect(rep: Report, events: J[]) {
  const all = events.map((e) => [e, workspaceShape(e)] as const);
  const good = all.filter(([, c]) => c !== null) as (readonly [J, J[]])[];
  const bad = all.filter(([, c]) => c === null).map(([e]) => e);
  const n = good.reduce((t, [e, c]) => t + c.length + (at(at(e, "data"), "more") as number), 0);
  const line = ([e, c]: readonly [J, J[]]) => {
    const d = at(e, "data");
    return `${c.length + (d.more as number)} file(s) around call ${d.tool_call_id as string} (`
      + WS_OPS.map((o) => `${c.filter((x) => x.op === o).length} ${o}`).join(", ")
      + `${d.truncated ? "; scan cut short" : ""})`;
  };
  rep.check("workspace effects", bad.length === 0, `the hook saw ${n} file(s) change around ${good.length} call(s): `
    + good.slice(0, 3).map(line).join("; ") + (good.length > 3 ? "; ..." : "")
    + ". Paths and files are salted commitments; this is the hook's report",
  bad.map((e) => `seq ${str(get(e, "seq"))}: ext.workspace.effect is not a workspace effect the signer writes`)
    .slice(0, 20), true);
}

const OTEL_EXT = "otel";
const SPAN_ID = /^[0-9a-f]{16}$/u;

/** What an imported record `e` says about the span tree (tracekit/otel_agents.py `info`). */
function otelInfo(e: J): [string, J] | null {
  const t = get(e, "type"), d = get(e, "data");
  if (!isObj(d)) return null;
  if (t === "ext") {
    if (get(d, "name") === OTEL_EXT && (get(d, "kind") === "agent" || get(d, "kind") === "link")) return [str(d.kind), d];
    return null;
  }
  if (t === "tool.call" || t === "model.exchange") {
    const x = isObj(get(e, "ext")) ? get(e, "ext") : null;
    const ot = x && isObj(x[OTEL_EXT]) ? x[OTEL_EXT] : null;
    const parent = ot && typeof get(ot, "parent") === "string" ? ot.parent : null;
    return ["call", { parent_span_id: parent }];
  }
  return null;
}

/** Whether `e` carries ext.otel as the OTLP import signer writes it. */
export function otelShape(e: J): string | null {
  if (typeof get(e, "span_id") !== "string") return null;
  const got = otelInfo(e);
  if (got === null) return null;
  const [kind, d] = got;
  if (kind === "call") {
    if (get(e, "type") !== "tool.call" && get(e, "type") !== "model.exchange") return null;
    if (get(e, "source") !== "import") return null;
    const ext = get(e, "ext");
    if (!isObj(ext) || !Object.hasOwn(ext, OTEL_EXT))
      return d.parent_span_id ? null : "call";
    const ot = ext[OTEL_EXT];
    if (!isObj(ot) || Object.keys(ot).some((k) => k !== "parent")) return null;
    const p = get(ot, "parent");
    return p === undefined || p === null || (typeof p === "string" && SPAN_ID.test(p)) ? "call" : null;
  }
  if (kind === "agent") {
    if (get(e, "type") !== "ext" || get(e, "source") !== "import") return null;
    const agent = get(d, "agent");
    const op = get(d, "operation");
    if (typeof agent !== "string" || !agent || [...agent].length > 128) return null;
    if (op !== "invoke_agent" && op !== "create_agent" && op !== "agent") return null;
    const p = get(d, "parent_span_id");
    if (p !== undefined && p !== null && (typeof p !== "string" || !SPAN_ID.test(p))) return null;
    const aid = get(d, "agent_id");
    if (aid !== undefined && aid !== null && (typeof aid !== "string" || !aid || [...aid].length > 128)) return null;
    return "agent";
  }
  const parent = get(d, "parent_span_id");
  return get(e, "type") === "ext" && get(e, "source") === "import"
    && isObj(d) && Object.hasOwn(d, "parent_span_id")
    && (parent === null || (typeof parent === "string" && SPAN_ID.test(parent))) ? "link" : null;
}

/** ext.otel (1.9.0): what an OTLP import records of a trace's agent tree. */
function checkOtel(rep: Report, events: J[]) {
  const shaped = events.map((e) => ({ e, s: otelShape(e) }));
  const bad = shaped.filter(({ s }) => s === null).map(({ e }) => e);
  const good = shaped.filter(({ s }) => s !== null);
  const n = new Map<string, number>();
  for (const { s } of good) n.set(s!, (n.get(s!) ?? 0) + 1);
  rep.check("otel import", bad.length === 0,
    `${good.length} record(s) carry ext.otel (${n.get("agent") ?? 0} agent, ${n.get("link") ?? 0} link, `
    + `${n.get("call") ?? 0} call parent): the application's report of its span tree, not checked for truth`,
    bad.map((e) => `seq ${str(get(e, "seq"))}: ext.otel is not an OpenTelemetry import the signer records`)
      .slice(0, 20), true);
}

/**
 * The data of `e` when it is an approval.harness record as the signer writes it (SignerService._complete): an `ext`
 * record, source signer, with the call's tool_call_id, source `hook`, the app's name, via `prompt` and whether the
 * record stands in place of the call's executed_against_policy gap; else null.
 */
function harnessShape(e: J): J | null {
  const d = get(e, "data");
  return get(e, "type") === "ext" && get(e, "source") === "signer" && isObj(d) && get(d, "name") === "approval.harness"
    && typeof get(d, "tool_call_id") === "string" && WS_ID.test(d.tool_call_id) && get(d, "source") === "hook"
    && typeof get(d, "harness") === "string" && d.harness.length >= 1 && d.harness.length <= 64
    && get(d, "via") === "prompt" && typeof get(d, "in_place_of_gap") === "boolean" ? d : null;
}

/**
 * ext.approval.harness (1.9.0): the app's word that its own prompt allowed a call the policy held. It is never a
 * Tracekit approval: no approval accounting reads it. Where `in_place_of_gap` is true the signer wrote it instead of the
 * call's executed_against_policy gap (a same-user signer); a record in any other shape is a warning.
 */
function checkApprovalHarness(rep: Report, events: J[]) {
  const good = events.map(harnessShape).filter((d): d is J => d !== null);
  const bad = events.filter((e) => harnessShape(e) === null);
  const apps = [...new Set(good.map((d) => d.harness as string))].sort().join(", ");
  rep.check("app approvals", bad.length === 0,
    `${good.length} held call(s) ran after the person allowed them in the app's own prompt (${apps || "none"}); `
    + `${good.filter((d) => d.in_place_of_gap === true).length} of them without a gap record. The app's word, not a `
    + "Tracekit approval",
  bad.map((e) => `seq ${str(get(e, "seq"))}: ext.approval.harness is not an app approval the signer writes`)
    .slice(0, 20), true);
}

/**
 * ext.constraint.lifted (1.9.0): a later prompt of the person ended a live constraint, as the hook reported it
 * (SignerService._constraint_lift). Each names a constraint.added of its run of the same kind (constraint_seq), lifted
 * once, and cites the person's prompt: a trusted input.observed of a UserPromptSubmit in its run, after that
 * constraint and before the lift (`events` holds both kinds too). Client-reported, so the agent's own process could
 * have sent one: TK-X204 reads lifts from the prompts, not from this record. Any other shape is a warning.
 */
function checkConstraintLifted(rep: Report, events: J[]) {
  const key = (run: J, seq: J) => JSON.stringify([run ?? null, seq ?? null]);
  const by = new Map(events.filter((e) => ["constraint.added", "input.observed"].includes(get(e, "type")))
    .map((e) => [key(get(e, "run_id"), get(e, "run_seq")), e]));
  const lifts = events.filter((e) => get(e, "type") === "ext" && get(get(e, "data") ?? {}, "name") === "constraint.lifted");
  const seen = new Set<string>(), bad: J[] = [];
  for (const e of lifts) {
    const d = get(e, "data"), at = get(e, "run_seq"), k = key(get(e, "run_id"), get(d, "constraint_seq"));
    if (!Number.isInteger(get(d, "constraint_seq")) || !Number.isInteger(get(d, "cites"))) {   // no bool, no list
      bad.push(e);
      continue;
    }
    const added = by.get(k), said = by.get(key(get(e, "run_id"), get(d, "cites")));
    const ok = added !== undefined && get(added, "type") === "constraint.added"
      && get(get(added, "data") ?? {}, "kind") === get(d, "kind") && said !== undefined
      && get(said, "type") === "input.observed" && get(get(said, "data") ?? {}, "trust") === "trusted"
      && typeof get(get(said, "data") ?? {}, "source") === "string"
      && get(get(said, "data") ?? {}, "source").endsWith(":UserPromptSubmit")
      && Number.isInteger(at) && get(added, "run_seq") < get(said, "run_seq") && get(said, "run_seq") < at
      && !seen.has(k);
    seen.add(k);
    if (!ok) bad.push(e);
  }
  rep.check("constraint lifts", bad.length === 0,
    `${lifts.length - bad.length} live constraint(s) lifted by a later prompt of the person, as their client reported it`,
  bad.map((e) => `seq ${str(get(e, "seq"))}: ext.constraint.lifted names no earlier constraint of its run with a `
    + "person's prompt between them").slice(0, 20), true);
}

const SP_INTEGRITY = /^(ok|seal bad|(truncated|edited) at \d+)$/u, SP_TS = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/u;
const spInt = (v: J, low = 0): boolean => typeof v === "number" && Number.isInteger(v) && v >= low;
const spTs = (v: J): boolean => v === null || v === undefined || typeof v === "string" && SP_TS.test(v);
const spHas = (d: J, k: string): boolean => d[k] !== undefined && d[k] !== null;

/**
 * The data of `e` when it is a spool.window or spool.event record as the signer writes it (SignerService._spool): an `ext`
 * record, source signer, the hook's word (`source: hook`) and the fields of its kind; else null.
 */
function spoolShape(e: J): J | null {
  const d = get(e, "data");
  if (!(get(e, "type") === "ext" && get(e, "source") === "signer" && isObj(d) && get(d, "source") === "hook")) return null;
  if (get(d, "name") === "spool.window") {
    return typeof get(d, "agent") === "string" && typeof get(d, "spooled_under") === "string" && WS_ID.test(d.spooled_under)
      && (!spHas(d, "first") || spInt(d.first)) && ["lines", "next", "epoch", "sealed", "missed_events", "duplicates", "outside_bound",
        "dropped"].every((k) => spInt(get(d, k))) && spInt(get(d, "base"), -1) && typeof get(d, "last") === "boolean" && spTs(get(d, "from_ts"))
      && spTs(get(d, "to_ts")) && (!spHas(d, "gap_seq") || spInt(d.gap_seq)) && typeof get(d, "integrity") === "string"
      && SP_INTEGRITY.test(d.integrity) && spTs(get(d, "signer_up_since")) ? d : null;
  }
  if (get(d, "name") !== "spool.event") return null;
  const ev = get(d, "event");
  return typeof get(d, "salt_id") === "string" && spInt(get(d, "window_seq")) && spInt(get(d, "i")) && spTs(get(d, "ts"))
    && (ev === "pre" || ev === "post" || ev === "observe") && (get(d, "mac") === "ok" || get(d, "mac") === "bad")
    && (!spHas(d, "tool_call_id") || typeof d.tool_call_id === "string" && WS_ID.test(d.tool_call_id))
    && (!spHas(d, "decision") || ["allowed", "blocked", "asked"].includes(d.decision as string))
    && (!spHas(d, "status") || d.status === "ok" || d.status === "error")
    && (!spHas(d, "client_seq") || spInt(d.client_seq)) && (!spHas(d, "events") || spInt(d.events, 2))
    && ["args_commitment", "result_commitment", "value_commitment"].every((k) => !spHas(d, k)
      || typeof d[k] === "string" && WS_COMMIT.test(d[k] as string))
    && ["prompted", "differs", "late"].every((k) => !spHas(d, k) || d[k] === true)
    && (ev !== "pre" || spHas(d, "decision") && spHas(d, "tool_call_id"))
    && (ev !== "post" || spHas(d, "status") && spHas(d, "tool_call_id"))
    && (ev !== "observe" || typeof get(d, "input_source") === "string") ? d : null;
}

/**
 * ext.spool.window and ext.spool.event (1.9.0): the hook's account of the calls it kept while the signer was down, which the
 * signer wrote after the client_counter_gap the missing client_seq values made: the hook's word, never a decision or a
 * result. A warning for a record in another shape, an integrity that isn't ok, a line whose MAC failed, a time outside the
 * window's bound, a window with no gap before it or one that disagrees with its gap's count, any events the hook left
 * undescribed (whether a cap was reached is its word), a signer that was already running when the window began, a window
 * whose seal counts fewer lines than the spool had reached, and a spool whose seal counts more lines than the windows
 * hold. `events` holds the run's gaps too.
 */
function checkSpoolRecords(rep: Report, events: J[]) {
  const windows: [J, J][] = [], lines: [J, J][] = [], bad: J[] = [], problems: string[] = [];
  for (const e of events) {
    const name = get(get(e, "data"), "name");
    if (get(e, "type") !== "ext" || typeof name !== "string" || !name.startsWith("spool.")) continue;
    const d = spoolShape(e);
    if (d === null) bad.push(e);
    else (d.name === "spool.window" ? windows : lines).push([e, d]);
  }
  const gaps = new Map<string, J>(events.filter((g) => get(g, "type") === "capture.gap"
    && get(get(g, "data"), "kind") === "client_counter_gap").map((g) => [`${str(get(g, "run_id"))}/${str(get(g, "run_seq"))}`, g]));
  const own = new Map<string, J[]>();
  for (const [e, d] of lines) {
    const k = `${str(get(e, "run_id"))}/${str(d.window_seq)}`;
    own.set(k, [...own.get(k) ?? [], d]);
  }
  const weight = (x: J): number => x.late === true || x.differs === true ? 0 : spHas(x, "events") ? x.events as number : 1;
  const sealed = new Map<string, number>(), next = new Map<string, number>(), byEpoch = new Map<string, [string, J, J[]][]>();
  for (const [e, d] of windows) {
    const where = `seq ${str(get(e, "seq"))}`, run = str(get(e, "run_id"));
    const mine = own.get(`${run}/${str(get(e, "run_seq"))}`) ?? [];
    const gap = spHas(d, "gap_seq") ? gaps.get(`${run}/${str(d.gap_seq)}`) : undefined;
    if (d.integrity !== "ok") problems.push(`${where}: the hook's account says ${d.integrity as string}`);
    if ((d.outside_bound as number) > 0) {
      problems.push(`${where}: ${d.outside_bound as number} line(s) are timed outside the window the signer's own records bound`);
    }
    if (!spHas(d, "gap_seq")) {   // a result that came after the signer was back (of a call already kept), or a spool sent
      // again (nothing written, nothing counted), needs none
      if (!(d.lines === 0 && d.dropped === 0) && (mine.length === 0 || !mine.every((x) => x.late === true))) {
        problems.push(`${where}: the window has no client_counter_gap before it`);
      }
    } else if (gap === undefined || (get(gap, "run_seq") as number) >= (get(e, "run_seq") as number)) {
      problems.push(`${where}: the window has no client_counter_gap before it`);
    } else {
      const k = `${run}/${d.spooled_under as string}/${str(d.epoch)}`;
      byEpoch.set(k, [...byEpoch.get(k) ?? [], [where, d, mine]]);
    }
    if ((d.dropped as number) > 0) {
      problems.push(`${where}: ${d.dropped as number} event(s) of this outage aren't in the record: the hook left them `
        + "undescribed (it keeps at most 1,000 lines or 8 MiB unsent; that a cap was reached is the hook's word)");
    }
    if ((d.sealed as number) < (d.next as number)) {
      problems.push(`${where}: the seal counts ${d.sealed as number} line(s), fewer than the ${d.next as number} the spool had reached`);
    }
    if (mine.length !== d.lines) problems.push(`${where}: the window says ${d.lines as number} line(s), the run holds ${mine.length}`);
    if (typeof d.signer_up_since === "string" && typeof d.from_ts === "string" && d.signer_up_since <= d.from_ts) {
      problems.push(`${where}: the signer was already running when the window began: the hook couldn't reach it, or this `
        + "account isn't what it says");
    }
    const k = `${run}/${d.spooled_under as string}`;
    sealed.set(k, Math.max(sealed.get(k) ?? 0, d.sealed as number));
    next.set(k, Math.max(next.get(k) ?? 0, d.next as number));
  }
  for (const [k, ws] of byEpoch) {   // an epoch's windows, together, hold what its gaps counted missed (one gap; more when a
    // second outage cut the flush: its first outage's lines then come in a window of the later gap)
    const run = k.slice(0, k.indexOf("/")), seqs = [...new Set(ws.map(([, d]) => d.gap_seq as number))];
    const miss = seqs.map((g) => get(get(gaps.get(`${run}/${str(g)}`) as J, "data"), "missed_events"));
    const counted = miss.every((m) => spInt(m)) ? (miss as number[]).reduce((t, m) => t + m, 0) : undefined;
    const held = ws.reduce((t, [, , mine]) => t + mine.reduce((u, x) => u + weight(x), 0), 0)
      + ws.reduce((t, [, d]) => t + (d.dropped as number), 0);
    if (counted !== held) problems.push(`${ws[0][0]}: the gap counts ${counted ?? "None"} missed event(s), the account ${held}`);
  }
  for (const [e, d] of lines) {
    if (d.differs === true) problems.push(`seq ${str(get(e, "seq"))}: a line differs from the event the run recorded at its client_seq`);
  }
  for (const [e, d] of lines) {
    if (d.mac === "bad") problems.push(`seq ${str(get(e, "seq"))}: a line's MAC failed: the line was edited after the hook wrote it`);
  }
  for (const [k, n] of next) {
    if (n < (sealed.get(k) as number)) {
      const cut = k.indexOf("/");
      problems.push(`run ${k.slice(0, cut)}: the spool for ${k.slice(cut + 1)} holds ${n} of ${sealed.get(k) as number} line(s) its seal counts`);
    }
  }
  for (const e of bad) problems.push(`seq ${str(get(e, "seq"))}: ext.${str(get(get(e, "data"), "name"))} is not a record the signer writes`);
  rep.check("signer outages", problems.length === 0, `the hook's account of signer outages: ${windows.length} window(s), `
    + `${lines.reduce((t, [, d]) => t + (spHas(d, "events") ? d.events as number : 1), 0)} event(s); the signer signed them `
    + "after the gap, the hook's word and not a decision or a result", problems.slice(0, 20), true);
}

/** A Tracekit Box engine, as verify names what its box is (tracekit/signer/service.py ENGINES). */
const ENGINES: Record<string, string> = { firecracker: "micro-VM" };
const BOXED = "PROOF AGAINST THE BOXED AGENT";
const DOORS = "the box's doors (its connections and file writes)";

/**
 * Whether `e` carries ext.box as the signer writes it: on run.registered only, {id, image_digest, allow, engine,
 * channel?}, under a Box daemon's identity (a uid): its box run, or with parent_run a run of its box's agent channel.
 */
function boxLabel(e: J): boolean {
  const v = isObj(get(e, "ext")) ? get(e.ext, "box") : null, d = get(e, "data");
  const i = isObj(d) ? get(d, "identity") : null, keys = isObj(v) ? Object.keys(v) : [];
  return get(e, "type") === "run.registered" && isObj(v) && isObj(i) && get(i, "scheme") === "uid"
    && ["id", "image_digest", "allow", "engine"].every((k) => keys.includes(k))
    && keys.every((k) => ["id", "image_digest", "allow", "engine", "channel"].includes(k))
    && typeof v.id === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(v.id) && typeof v.image_digest === "string"
    && /^sha256:[0-9a-f]{64}$/.test(v.image_digest) && Array.isArray(v.allow)
    && v.allow.every((a: J) => typeof a === "string") && typeof v.engine === "string"
    && Object.hasOwn(ENGINES, v.engine) && (!Object.hasOwn(v, "channel") || v.channel === "agent");
}

/**
 * ext.box: the label of a Tracekit Box box's run (its daemon's account of the box, with the engine from the signer's
 * own config) and of each run its agent channel registered (a copy, with parent_run). The signing key was outside that
 * box, so the runs are proof against the agent in it, and no more: an agent run's records are its own account, the
 * box's doors held it, and anything running as the daemon's or the signer's user on the host is outside the claim.
 * Anywhere else, or in another shape, a warning and no claim. Only the bundle's own runs are claimed for
 * (rep.firsts): a run-set's records of other runs carry their labels too.
 */
function checkBox(rep: Report, events: J[]) {
  const bad = events.filter((e) => !boxLabel(e));
  if (bad.length) {
    rep.check("boxed agent", false, `${bad.length} record(s) carry ext.box where or how the signer never writes it: `
      + "no proof against a boxed agent", bad.map((e) => `seq ${str(get(e, "seq"))}: ext.box is not a box's label on `
      + "its run.registered").slice(0, 20), true);
    return;
  }
  const good = events.filter((e) => rep.firsts.has(get(e, "seq")));
  if (!good.length) return;   // labels of runs this bundle doesn't hold
  const one = good.length === 1, agent = good.some((e) => Object.hasOwn(e.data, "parent_run"));
  const kinds = [...new Set(good.map((e) => ENGINES[e.ext.box.engine]))].sort(byCodePoint).join(", ");
  rep.check("boxed agent", true, `${BOXED} (${kinds}): the signing key was outside its box for `
    + `${one ? "this run" : `these ${good.length} runs`}.`, [one && agent
    ? `This run's records are the agent's own account of its calls; ${DOORS} are the record of what it could do.`
    : one ? `This run's records are ${DOORS}, as the Box daemon recorded them.`
      : `In these runs, the agent's records are its own account of its calls; ${DOORS} are the record of what it `
        + "could do.",
  "Before you run anything the box wrote, review it: code you run on this machine can reach the key.",
  ...rep.anchored.map((a) => `anchored by ${a}`)]);
}

/** Whether the parser read `o[k]` as a number token with a fraction or exponent: Python's float, never an int. */
const isFloat = (floats: Floats, o: J, k: string | number) => !!floats.get(o)?.has(k);
const NO_FLOATS: Floats = new WeakMap();   // for values this verifier computed
/** A number as Python prints it: a float-written whole number with `.0`. */
// lean: integral floats below 1e16 only; Python's repr of others (1e+16, 1e-05) differs from JavaScript's
const pyNum = (v: number, float: boolean) => float && Number.isInteger(v) && Math.abs(v) < 1e16 ? `${v}.0` : JSON.stringify(v);
/** Python's json.dumps(v), as the reference's messages print values: ", " and ": " between items, and every character
 * past ASCII escaped; `float`: v was written as a float. */
function dumps(v: J, floats = NO_FLOATS, float = false): string {
  if (Array.isArray(v)) return `[${v.map((x, i) => dumps(x, floats, isFloat(floats, v, i))).join(", ")}]`;
  if (isObj(v)) return `{${Object.entries(v).map(([k, x]) => `${dumps(k)}: ${dumps(x, floats, isFloat(floats, v, k))}`)
    .join(", ")}}`;
  if (typeof v === "number") return pyNum(v, float);
  return JSON.stringify(v).replace(/[\x7f-\uffff]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
}
/** Python's str(v), as an f-string prints a value: a list or an object with its items' repr (`['g-1', None]`). */
function pyStr(v: J, floats = NO_FLOATS, float = false): string {
  const item = (x: J, f: boolean) => typeof x === "string" ? quoted(x) : pyStr(x, floats, f);
  return Array.isArray(v) ? `[${v.map((x, i) => item(x, isFloat(floats, v, i))).join(", ")}]`
    : isObj(v) ? `{${Object.entries(v).map(([k, x]) => `${quoted(k)}: ${item(x, isFloat(floats, v, k))}`).join(", ")}}`
      : typeof v === "number" ? pyNum(v, float) : str(v);
}

// intent grants (docs/intent-grants.md), as tracekit/grants.py and tracekit/pcm read them; payments are the one intent
/** The minor units of each currency an amount is shown in (grants.DECIMALS). */
const DECIMALS: Record<string, number> = { USD: 2, EUR: 2, GBP: 2, INR: 2, CAD: 2, AUD: 2, CHF: 2, SGD: 2, JPY: 0,
  USDC: 6, USDT: 6 };
/** payment.send's schema document (grants.PAYMENT): a grant's intent names its hash. */
const PAYMENT = { pcm_schema: 0, name: "payment.send", grant: true, fields: {
  amount: { type: "int", min: 1, max: Number.MAX_SAFE_INTEGER },
  currency: { type: "id", pattern: "[A-Z][A-Z0-9]{2,9}" },
  payee: { type: "id", pattern: "[A-Za-z0-9._:@/+=-]{1,128}" } } } as const;
const FIELDS: Record<string, J> = PAYMENT.fields;
const CAVEAT_OPS: Record<string, string[]> = { int: ["==", "<=", ">=", "<", ">"], id: ["==", "in"] };
const GRANT_KEYS = ["name", "id", "grant", "tools", "limits", "used", "self_approved", "first", "description"];
const MAX_TOOLS = 16;   // the tools one grant names (grants.MAX_TOOLS)
const ID_RE = /^[A-Za-z0-9._:-]{1,128}$/, NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
// rpc_schema.TS, whose \d Python's re reads as any decimal digit
const TS_RE = /^\p{Nd}{4}-\p{Nd}{2}-\p{Nd}{2}T\p{Nd}{2}:\p{Nd}{2}:\p{Nd}{2}\.\p{Nd}{6}Z$/u;
/** Whether `o` is an object with every key of `need` and no key outside `need` and `may` (a closed JSON Schema). */
const shaped = (o: J, need: string[], may: string[] = []) => isObj(o) && need.every((k) => Object.hasOwn(o, k))
  && Object.keys(o).every((k) => need.includes(k) || may.includes(k));
/** Whether `v` is a string of at most `n` characters, all of it matching `re`. */
const short = (v: J, n: number, re?: RegExp) => typeof v === "string" && [...v].length <= n && (!re || re.test(v));
const opt = (o: J, k: string, ok: (v: J) => boolean) => !Object.hasOwn(o, k) || ok(o[k]);
/** A PCM grant as rpc_schema.PCM_GRANT has it. */
const isPcmGrant = (g: J, floats: Floats) => shaped(g, ["pcm_grant", "ts", "issuer", "subject", "intent", "caveats",
  "expires_at", "delegable", "parent", "sig"]) && g.pcm_grant === 0 && !isFloat(floats, g, "pcm_grant")
  && short(g.ts, 27, TS_RE) && short(g.expires_at, 27, TS_RE)
  && shaped(g.issuer, ["kind", "id", "run", "tenant"], ["person", "approval_id"])
  && ["person", "agent"].includes(g.issuer.kind) && short(g.issuer.id, 256) && opt(g.issuer, "person", (v) => short(v, 256))
  && short(g.issuer.run, 128, ID_RE) && short(g.issuer.tenant, 128, ID_RE)
  && opt(g.issuer, "approval_id", (v) => short(v, 128, ID_RE)) && short(g.subject, 256, /^[a-z0-9_]+:[^\n]+$/)
  && short(g.intent, 136, /^[a-z][a-z0-9_.-]{0,63}@sha256:[0-9a-f]{64}$/) && Array.isArray(g.caveats)
  && g.caveats.length <= 16 && g.caveats.every((c: J) => shaped(c, ["field", "op", "value"]) && short(c.field, 64, NAME_RE)
    && ["==", "<=", ">=", "<", ">", "in"].includes(c.op)) && typeof g.delegable === "boolean"
  && (g.parent === null || short(g.parent, 71, /^sha256:[0-9a-f]{64}$/))
  && shaped(g.sig, ["key", "sig"]) && short(g.sig.key, 300) && g.sig.key !== "" && short(g.sig.sig, 88);
/** A grant's limits as rpc_schema._LIMITS has them. */
const isLimits = (v: J, floats: Floats) => Array.isArray(v) && v.length >= 1 && v.length <= 4 && v.every((x) =>
  shaped(x, ["op", "max"], ["field"]) && ["sum", "count"].includes(x.op) && opt(x, "field", (f) => short(f, 64, NAME_RE))
  && Number.isSafeInteger(x.max) && !isFloat(floats, x, "max") && x.max >= 1);
/** pcm._FITS: whether `v` is a valid value of field `f`; `float`: v was written as a float, which is no int. */
// lean: the int and id rules, the types payment.send uses; port the rest with an intent whose fields use them
const fits = (f: J, v: J, float: boolean) => f.type === "int" ? Number.isInteger(v) && !float && f.min <= v && v <= f.max
  : typeof v === "string" && [...v].length <= 128 && new RegExp(`^(?:${f.pattern})$`).test(v);
/** pcm.check_args of payment.send: what is wrong with call `fields`, an object. */
function argErrors(fields: J, floats: Floats): string[] {
  const out = Object.keys(fields).filter((k) => !Object.hasOwn(FIELDS, k)).map((k) => `args.${k}: not in the schema`);
  for (const [k, f] of Object.entries(FIELDS)) {
    if (!Object.hasOwn(fields, k)) out.push(`args.${k}: missing`);
    else if (!fits(f, fields[k], isFloat(floats, fields, k)))
      out.push(`args.${k}: ${dumps(fields[k], floats, isFloat(floats, fields, k)).slice(0, 64)} is not a valid ${f.type}`);
  }
  return out;
}
/** A grant's short id (grants.grant_id): `g-` and the first 16 hex digits of its hash. */
const grantId = async (g: J) => "g-" + (await sha256hex(bytes(canonicalize(g)))).slice(0, 16);

/** grants.number: minor units as the number a person reads (`200`, `0.5`); the minor units for an unknown currency. */
function number(minor: J, cur: J): string {
  const d = typeof cur === "string" && Object.hasOwn(DECIMALS, cur) ? DECIMALS[cur] : null;
  if (d === null || !Number.isInteger(minor)) return dumps(minor).slice(0, 32);
  const frac = minor % 10 ** d;
  return `${(minor - frac) / 10 ** d}` + (frac ? "." + String(frac).padStart(d, "0").replace(/0+$/, "") : "");
}
/** grants.show: minor units as a person reads them (`200 USDC`), by name for an unknown currency. */
const show = (minor: J, cur: J) => `${number(minor, cur)} `
  + (typeof cur === "string" && Object.hasOwn(DECIMALS, cur) && Number.isInteger(minor) ? cur : `${str(cur)} (minor units)`);

/** grants.problems for a payment grant, as a verifier asks (no ceiling), of caveats and limits already of their shape;
 * `tools`: the record's, the tools whose calls the grant covers. */
function grantProblems(caveats: J[], limits: J[], tools: J, expiresAt: string, now: string, floats: Floats): string[] {
  const out: string[] = [], pinned = new Map<string, J>(), seen = new Set<string>();
  for (const c of caveats) {   // pcm.check_caveats
    const f = Object.hasOwn(FIELDS, c.field) ? FIELDS[c.field] : null, vals = c.op === "in" ? c.value : [c.value];
    const said = `${c.field} ${c.op} ${dumps(c.value, floats, isFloat(floats, c, "value")).slice(0, 64)}`;
    if (!f) out.push(`${said}: no field ${c.field} in payment.send`);
    else if (!CAVEAT_OPS[f.type].includes(c.op)) out.push(`${said}: ${c.op} does not apply to a ${f.type} field`);
    else if (!(Array.isArray(vals) && vals.length >= 1 && vals.length <= 64 && vals.every((x, i) => fits(f, x,
      c.op === "in" ? isFloat(floats, vals, i) : isFloat(floats, c, "value"))) && new Set(vals).size === vals.length))
      out.push(`${said}: not a valid ${f.type} value`);
  }
  if (!(Array.isArray(tools) && tools.length > 0 && tools.length <= MAX_TOOLS && new Set(tools).size === tools.length
    && tools.every((t) => typeof t === "string" && t !== "" && [...t].length <= 256)))
    out.push(`a grant names the tools whose calls it covers: 1 to ${MAX_TOOLS} distinct tool names`);
  for (const c of caveats) if (c.op === "==" || c.op === "in") pinned.set(c.field, c);
  const cur = pinned.get("currency");
  if (cur?.op !== "==") out.push("a payment grant names its one currency (currency == USDC)");
  else if (typeof cur.value === "string" && !Object.hasOwn(DECIMALS, cur.value))   // else check_caveats said it
    out.push(`tracekit knows the units of ${Object.keys(DECIMALS).sort().join(", ")}; ${cur.value} isn't one of them`);
  if (!pinned.has("payee")) out.push("a payment grant names its payees (payee in [...])");
  for (const x of limits) {   // the rest of a limit's rule is its shape's (isLimits)
    const k = JSON.stringify([x.op, x.field ?? null]);
    const f = x.field ?? "amount";
    if ((x.op === "sum") !== Object.hasOwn(x, "field") || !(Object.hasOwn(FIELDS, f) && FIELDS[f].type === "int"))
      out.push(`limit ${dumps(x, floats).slice(0, 96)}: a limit is {op: sum, field, max} of a whole-number field (amount) `
        + "or {op: count, max}, max a whole number above zero");
    else if (seen.has(k)) out.push(`limit ${x.op} ${x.field ?? ""}: given twice`.replace(/  /g, " "));
    seen.add(k);
  }
  if (!limits.some((x) => x.op === "sum" && x.field === "amount"))
    out.push("a payment grant has a total (a sum limit of amount)");
  const day = new Date(Date.parse(now.slice(0, 19) + "Z") + 86400_000).toISOString().slice(0, 19) + now.slice(19);
  if (!(now < expiresAt && expiresAt <= day)) out.push(`expires_at ${expiresAt} is not in the next 24 h`);
  return out;
}

/** grants._why: why `fields` break caveat `c`, in words. */
function brokenBy(c: J, fields: J): string {
  const v = get(fields, c.field), cur = get(fields, "currency");
  if (c.field === "amount" && (c.op === "<=" || c.op === "<"))
    return `amount ${show(v, cur)} is over ${show(c.value - Number(c.op === "<"), cur)} each`;
  if (c.field === "amount" && (c.op === ">=" || c.op === ">"))
    return `amount ${show(v, cur)} is under ${show(c.value + Number(c.op === ">"), cur)} each`;
  const allowed: J[] = c.op === "in" ? c.value : [c.value];
  return `${c.field} ${dumps(v).slice(0, 64)} is not ${allowed.length > 1 ? "one of " : ""}`
    + allowed.slice(0, 8).map((x) => dumps(x).slice(0, 64)).join(", ")
    + (allowed.length > 8 ? ` and ${allowed.length - 8} more` : "");
}

/**
 * grants.check: [the totals after a call with `fields`, null] when grant `gid`'s entry `g` ({grant, limits, used,
 * revoked}) releases it at `now`, else [null, why not]. Its caveats passed grantProblems and the fields argErrors, so
 * each caveat compares values of one type (pcm.satisfies).
 */
function grantCheck(gid: string, g: J, fields: J, now: string): [J[] | null, string | null] {
  if (g.revoked) return [null, `grant ${gid} was revoked`];
  if (now >= g.grant.expires_at) return [null, `grant ${gid} expired at ${g.grant.expires_at}`];
  for (const c of g.grant.caveats) {
    const v = fields[c.field], w = c.value;
    if (!(c.op === "in" ? w.includes(v) : c.op === "==" ? v === w : c.op === "<=" ? v <= w : c.op === "<" ? v < w
      : c.op === ">=" ? v >= w : v > w)) return [null, `grant ${gid}: ${brokenBy(c, fields)}`];
  }
  const used = g.limits.map((x: J, i: number) => g.used[i] + (x.op === "sum" ? fields[x.field] : 1));
  for (const [i, x] of g.limits.entries()) {
    if (used[i] <= x.max) continue;
    const before = g.used[i], cur = fields.currency;
    return [null, `grant ${gid}: ` + (x.op === "count" ? `${str(before)} of ${x.max} payments made`
      : `${number(before, cur)} of ${show(x.max, cur)} used; this call needs ${show(used[i] - before, cur)}`)];
  }
  return [used, null];
}

/**
 * Why `e` is not an intent.grant record as the signer writes one (SignerService._grant_issue), or null: a PCM grant of
 * payment.send (`payment`, its schema ref), issued by a person for this very run and tenant, never passed on, its id its
 * hash's; caveats, tools and limits a grant may have, an expiry within 24 h of its issue; and its totals those of no
 * call, or of the held call it was issued from (`first`), which must be within it.
 */
async function grantIssued(e: J, payment: string, floats: Floats): Promise<string | null> {
  const d = get(e, "data");
  if (get(e, "source") !== "signer" || !isObj(d) || !Object.keys(d).every((k) => GRANT_KEYS.includes(k))
    || typeof get(d, "id") !== "string" || !Array.isArray(get(d, "used"))
    || !d.used.every((u: J, i: number) => Number.isInteger(u) && !isFloat(floats, d.used, i)) || !isPcmGrant(get(d, "grant"), floats)
    || !isLimits(get(d, "limits"), floats) || typeof get(d, "self_approved") !== "boolean")
    return "an intent.grant record that is not as the signer writes one";
  const g = d.grant;
  if (g.intent !== payment) return `a grant of intent ${cut(g.intent, 80)}, which this verifier doesn't know`;
  const id = await grantId(g);
  if (d.id !== id) return `grant ${cut(d.id, 24)} is not its grant's id (${id})`;
  if (g.issuer.kind !== "person" || g.issuer.run !== get(e, "run_id") || g.issuer.tenant !== get(e, "tenant")
    || g.parent !== null || g.delegable !== false) return `grant ${id} is not a person's, for this run and tenant, kept to its run`;
  const bad = grantProblems(g.caveats, d.limits, get(d, "tools"), g.expires_at, g.ts, floats);
  if (bad.length) return `grant ${id}: ${cut(bad.join("; "), 300)}`;
  let used: J[] | null = d.limits.map(() => 0);
  const f = get(d, "first");
  if (f !== null) {
    const fields = isObj(f) ? get(f, "fields") : null;
    if (!(isObj(fields) && !argErrors(fields, floats).length && typeof get(f, "approval_id") === "string"
      && typeof get(f, "tool_call_id") === "string")) return `grant ${id}: its first use is not a held call's`;
    const [after, why] = grantCheck(id, { grant: g, limits: d.limits, used, revoked: false }, fields, g.ts);
    if (why) return `grant ${id} was issued from a held call outside it (${why})`;
    used = after;
  }
  if (!same(d.used, used))
    return `grant ${id} starts with totals ${dumps(d.used, floats).slice(0, 64)}, not ${dumps(used)}`;
  if (Object.hasOwn(d, "description") && !short(d.description, 512))
    return `grant ${id}: its description is not a string of at most 512 characters`;
  return null;
}

/** Whether `e` is a decision whose rule ids name TK-GRANT: one a grant released, as its ext.grant must say. */
const tkGrant = (e: J) => get(e, "type") === "policy.decision" && isObj(get(e, "data"))
  && Array.isArray(get(e.data, "rule_ids")) && e.data.rule_ids.includes("TK-GRANT");

/**
 * intent.grant, intent.revoked and ext.grant (docs/intent-grants.md): the grants people issued for a run, their
 * revocations, and the calls they released. Each grant is checked as grantIssued says; each released call against its
 * grant, as the signer decided it: a policy.decision flagged with TK-GRANT, its grant recorded earlier in the same run
 * and not revoked before it, decided before the grant expired, of a tool the grant covers, its fields those of the
 * intent (whole numbers where they count) and within every caveat, its totals the previous call's plus its own, whole
 * numbers within every limit, and its tier the record's (T2: an executor or gateway decided and ran the call; T1: the
 * arguments the harness reported). A release that breaks its grant fails the line, and so does one whose grant the
 * bundle doesn't hold earlier in its run, or holds only in a record a signer never writes, a decision flagged TK-GRANT
 * without ext.grant, and a tier that isn't the record's: the records are the signer's own word that the call was within
 * a person's grant. Any other record in a shape the signer never writes is a warning, as for every ext name. `events`
 * also holds the decisions TK-GRANT names (checkExt); `floats`: the parser's, so a number written as a float is no whole
 * number.
 */
export async function checkGrants(rep: Report, events: J[], floats: Floats) {
  const payment = `payment.send@sha256:${await sha256hex(bytes(canonicalize(PAYMENT)))}`;
  const live = new Map<string, J>(), invalid = new Set<string>(), bad: string[] = [], broken: string[] = [];
  const issuers = new Set<string>();
  const tiers: Record<string, number> = { T1: 0, T2: 0 };
  let issued = 0, selfish = 0, revoked = 0;
  const seq = (e: J) => Number.isInteger(get(e, "seq")) ? e.seq : -1;
  for (const e of [...events].sort((a, b) => seq(a) - seq(b))) {
    const where = `seq ${pyStr(get(e, "seq"), floats, isFloat(floats, e, "seq"))}`, d = get(e, "data");
    const key = (id: string) => JSON.stringify([get(e, "tenant"), get(e, "run_id"), id]);   // a grant's id is a string
    const name = get(e, "type") === "ext" && isObj(d) ? get(d, "name") : null;
    if (name === "intent.grant") {
      const why = await grantIssued(e, payment, floats);
      if (why) {
        bad.push(`${where}: ${why}`);
        if (typeof get(d, "id") === "string") invalid.add(key(d.id));   // what it released is released under no valid grant
        continue;
      }
      live.set(key(d.id), { grant: d.grant, tools: d.tools, limits: d.limits, used: d.used, revoked: false });
      issued++;
      selfish += Number(d.self_approved);
      if (!d.self_approved) issuers.add(d.grant.issuer.person || d.grant.issuer.id);
    } else if (name === "intent.revoked") {
      const g = typeof get(d, "id") === "string" ? live.get(key(d.id)) : undefined;
      if (get(e, "source") !== "signer" || !g || g.revoked) bad.push(`${where}: revokes no grant still live in its run`);
      else {
        g.revoked = true;
        revoked++;
      }
    }
    if (!(isObj(get(e, "ext")) && Object.hasOwn(e.ext, "grant"))) {
      if (tkGrant(e))
        broken.push(`${where}: a decision flagged TK-GRANT carries no ext.grant: it names no grant it was released under`);
      continue;
    }
    const x = e.ext.grant, g = isObj(x) && typeof get(x, "id") === "string" ? live.get(key(x.id)) : undefined;
    if (!(tkGrant(e) && get(d, "decision") === "flag" && shaped(x, ["id", "fields", "used", "tier"]))) {
      bad.push(`${where}: ext.grant is not on a decision a grant released, as the signer writes it`);
      continue;
    }
    const errs = !g ? [] : isObj(x.fields) ? argErrors(x.fields, floats) : ["not an object"];
    if (!g && typeof x.id === "string" && invalid.has(key(x.id)))
      broken.push(`${where}: released under grant ${cut(x.id, 24)}, whose record is not as the signer writes one`);
    else if (!g) broken.push(`${where}: names grant ${cut(pyStr(x.id, floats, isFloat(floats, x, "id")), 24)}, which this `
      + "bundle doesn't hold earlier in the run (export the whole run to check it)");
    else if (errs.length) broken.push(`${where}: the fields it records are not a payment.send call's (${cut(errs[0], 120)})`);
    else if (!g.tools.includes(get(d, "tool")))
      broken.push(`${where}: released a call of ${dumps(get(d, "tool"), floats, isFloat(floats, d, "tool")).slice(0, 64)}, `
        + `a tool grant ${x.id} doesn't cover`);
    else {
      const [used, why] = grantCheck(x.id, g, x.fields, get(e, "ts") || "");
      if (why) broken.push(`${where}: released a call the grant holds (${why})`);
      else if (!(Array.isArray(x.used) && x.used.every((u: J, i: number) => Number.isInteger(u) && !isFloat(floats, x.used, i))
        && same(x.used, used)))
        broken.push(`${where}: records totals ${dumps(x.used, floats).slice(0, 64)}, not ${dumps(used)}`);
      else if (x.tier !== (get(e, "tier") === "T2" ? "T2" : "T1"))
        broken.push(`${where}: says tier ${cut(pyStr(x.tier, floats, isFloat(floats, x, "tier")), 8)}, the record `
          + (truthy(get(e, "tier")) ? pyStr(e.tier, floats, isFloat(floats, e, "tier")) : "T1"));
      else {
        g.used = used;
        tiers[x.tier]++;
      }
    }
  }
  rep.check("intent grants", !bad.length && !broken.length, `${issued} grant(s)`
    + (issuers.size ? ` by ${cut([...issuers].sort(byCodePoint).join(", "), 200)}` : "")
    + (selfish ? ` (${selfish} self-approved: issued by the run's own user, which the agent can be)` : "")
    + (revoked ? `, ${revoked} revoked` : "") + `; ${tiers.T1 + tiers.T2} call(s) released within them (${tiers.T2} at `
    + `T2, decided and run by an executor or gateway; ${tiers.T1} at T1, on the arguments the harness reported), each `
    + "re-checked against its grant and its running totals", [...broken, ...bad].slice(0, 20), !broken.length);
}

type ExtCheck = (rep: Report, events: J[], floats: Floats) => void | Promise<void>;
/**
 * ext.approval.decision (1.8.0): each approval.consumed names a policy.decision of its own run, tool_call_id and attempt
 * that comes before it. The signer writes the decision it checked the approval's use against; the check is a warning,
 * not a failure, when the bundle doesn't hold it (an ext name is non-critical).
 */
export function checkApprovalDecision(rep: Report, events: J[]): void {
  const decisions = new Map<string, J[]>(), at = (v: J): number => typeof v === "number" ? v : 0;
  const key = (e: J, id: string) => JSON.stringify([get(e, "run_id"), id]);
  for (const e of events) {
    const d = get(e, "data");
    if (get(e, "type") === "policy.decision" && isObj(d) && typeof d.decision_id === "string")
      decisions.set(key(e, d.decision_id), [...(decisions.get(key(e, d.decision_id)) ?? []), e]);
  }
  let n = 0;
  const bad: J[] = [];
  for (const e of events) {
    if (!extNames(e).includes("approval.decision")) continue;
    n++;
    if (get(e, "type") !== "approval.consumed") {
      bad.push(e);
      continue;
    }
    const ext = isObj(get(e, "ext")) ? e.ext : {};
    const did = ext["approval.decision"];
    const before = typeof did === "string" ? (decisions.get(key(e, did)) ?? [])
      .filter((d) => at(get(d, "run_seq")) < at(get(e, "run_seq"))) : [];
    if (typeof did !== "string" || !before.some((d) =>
      (get(d, "tool_call_id") ?? get(get(d, "data"), "tool_use_id")) === get(e, "tool_call_id")
      && at(get(d, "attempt")) === at(get(e, "attempt")))) bad.push(e);
  }
  if (n) rep.check("approval decision", bad.length === 0,
    bad.length === 0 ? `${n} record(s) name a policy.decision of their run, call id and attempt before them`
      : `the record(s) at seq ${bad.slice(0, 5).map((e) => str(get(e, "seq"))).join(", ")} carry `
        + "ext.approval.decision without naming a policy.decision of their run, call id and attempt before it",
    [], true);
}

/**
 * The ext names this verifier interprets (the VERSIONS rows' "ext" in tracekit/bundle_v2.py): name -> its check, whose
 * lines are its own: every other line of the report reads the same without them (docs/format-v2.md §9). Names that
 * share a check are read together, once: a grant, its revocation and the calls it released.
 */
const EXT_CHECKS = new Map<string, ExtCheck>([["amended", checkAmended], ["openshell.policy", checkOpenshellPolicy],
  ["box", checkBox], ["approval.decision", checkApprovalDecision], ["intent.grant", checkGrants],
  ["intent.revoked", checkGrants], ["grant", checkGrants], ["workspace.effect", checkWorkspaceEffect],
  ["approval.harness", checkApprovalHarness], ["spool.window", checkSpoolRecords],
  ["spool.event", checkSpoolRecords], ["otel", checkOtel], ["constraint.lifted", checkConstraintLifted]]);
const MAX_UNREAD = 20;   // `not interpreted` lines, one per ext name; the rest on one line
/** A run's problems past which its later records go unchecked: forged records cost a verifier little. */
const RUN_PROBLEMS = 20;

/** The ext names an event carries: its `ext` field's keys, and an `ext` record's name. */
const extNames = (e: J): J[] => [...Object.keys(isObj(get(e, "ext")) ? e.ext : {}),
  ...get(e, "type") === "ext" ? [at(at(e, "data"), "name")] : []];

// what records need of a verifier, as tracekit/bundle_v2.py's needs and raised_by read its VERSIONS (versions.json is a
// copy, which tests/test_ts_verifier.py holds to it): the version that added the ext slot, and how an ext name is marked
type Row = { types: string[]; fields: Record<string, string[]>; values: Record<string, Record<string, J[]>>;
  ext?: string[]; layout?: string[] };
const ROWS = VERSIONS_JSON as Record<string, Row>, EXT_SLOT = "1.4.0", EXT_NAME = "ext name ";
const usesSlot = (e: J) => Object.hasOwn(e, "ext") || get(e, "type") === "ext";

/** The entries of `row` that `e` uses: `type`, `type.field`, `type.field=value` (by type too) and EXT_NAME + name. */
function entries(e: J, row: Row): string[] {
  const typ = str(get(e, "type")), data = isObj(get(e, "data")) ? e.data : {};
  return [...row.types.includes(typ) ? [typ] : [],
    ...(row.fields[typ] ?? []).filter((f) => Object.hasOwn(data, f)).map((f) => `${typ}.${f}`),
    ...Object.entries(row.values[typ] ?? {}).filter(([f, vs]) => Object.hasOwn(data, f) && vs.some((v) => v === data[f]))
      .map(([f]) => `${typ}.${f}=${str(data[f])}`),
    ...extNames(e).filter((n) => (row.ext ?? []).includes(n as string)).map((n) => EXT_NAME + str(n))];
}

/** The verifier_min_version records `events` in `layout` need: the newest row whose entries other than ext names they
 * use, EXT_SLOT at least when one uses the slot. */
function needs(events: J[], layout: string[]): string {
  const order = ["1.0.0", ...Object.keys(ROWS)];
  let need = "1.0.0";
  for (const [version, row] of Object.entries(ROWS))
    if (layout.some((x) => (row.layout ?? []).includes(x))
      || events.some((e) => entries(e, row).some((x) => !x.startsWith(EXT_NAME)))) need = version;
  return events.some(usesSlot) && order.indexOf(need) < order.indexOf(EXT_SLOT) ? EXT_SLOT : need;
}

/** What makes `events` in `layout` need `version`, with the seqs of the records (the first five). */
function raisedBy(events: J[], version: string, layout: string[]): string[] {
  const seqs = new Map<string, J[]>();
  for (const e of events)
    for (const x of [...entries(e, ROWS[version] ?? { types: [], fields: {}, values: {} }).filter((x) => !x.startsWith(EXT_NAME)),
      ...version === EXT_SLOT && usesSlot(e) ? ["ext"] : []]) {
      if (!seqs.has(x)) seqs.set(x, []);
      seqs.get(x)!.push(get(e, "seq"));
    }
  return [...[...seqs].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([x, s]) => `${x}: seq ${s.slice(0, 5).map(str)
    .join(", ")}` + (s.length > 5 ? ` and ${s.length - 5} more` : "")),
  ...layout.filter((x) => (ROWS[version]?.layout ?? []).includes(x))];
}

/** `verifier minimum`, a warning only when the manifest's verifier_min_version (`said`) is below what the records and
 * the layout of `names` need: the manifest is never signed, and edited down it lets an older verifier claim more. A
 * record it can't read (no type, data or seq: other checks fail it) needs nothing. */
function checkMinimum(rep: Report, all: J[], names: string[], said: string) {
  const events = all.filter((e) => isObj(e) && typeof e.type === "string" && Object.hasOwn(e, "seq") && isObj(e.data)
    && (e.type !== "ext" || Object.hasOwn(e.data, "name")));
  const layout = names.some((n) => PART.test(n)) ? ["run parts"] : [], need = needs(events, layout);
  if (need !== "1.0.0" && newer(need, said))   // a row raised it (0.x bundles need the base)
    rep.check("verifier minimum", false, `the records need tracekit >= ${need}, the manifest asks for ${said}: a verifier `
      + `older than ${need} may have read this bundle and claimed more than its records show`,
    raisedBy(events, need, layout).slice(0, 20), true);
}

/**
 * A line per ext name the records carry: its EXT_CHECKS check, or a `not interpreted` warning. The records were checked
 * like every other (signature, chain, inclusion); `full`: the manifest's advisory verifier_version; `floats`: the
 * parser's.
 */
export async function checkExt(rep: Report, events: J[], full: J, floats: Floats) {
  const carry = new Map<string, J[]>();   // name -> the events carrying it
  for (const e of events)
    for (const n of new Set(extNames(e).map((x) => cut(str(x), 64)))) {
      if (!carry.has(n)) carry.set(n, []);
      carry.get(n)!.push(e);
    }
  const later = typeof full === "string" && /^\d{1,9}(\.\d{1,9}){0,2}$/.test(full) && newer(full, READS)
    ? `; tracekit >= ${full} checks it` : "";
  let shown = 0, more = 0;
  const done = new Set<ExtCheck>();
  // records a check reads beside its names' own: the decisions TK-GRANT names, ext.grant or not; the decisions
  // ext.approval.decision names
  const also = new Map<ExtCheck, J[]>([[checkGrants, events.filter(tkGrant)],
    [checkSpoolRecords, carry.has("spool.window") || carry.has("spool.event")
      ? events.filter((e) => get(e, "type") === "capture.gap") : []],
    [checkApprovalDecision, events.filter((e) => get(e, "type") === "policy.decision")],
    [checkConstraintLifted, carry.has("constraint.lifted")
      ? events.filter((e) => ["constraint.added", "input.observed"].includes(get(e, "type"))) : []]]);
  const run = async (f: ExtCheck) => {   // once, over the records of every name it reads and what it reads beside them
    done.add(f);
    await f(rep, [...new Set([...[...carry].filter(([k]) => EXT_CHECKS.get(k) === f).flatMap(([, v]) => v),
      ...also.get(f) ?? []])], floats);
  };
  for (const [n, es] of [...carry].sort(byKey)) {
    const interpret = EXT_CHECKS.get(n);
    if (interpret) {
      if (!done.has(interpret)) await run(interpret);
    } else if (shown < MAX_UNREAD) {
      shown++;
      rep.check("not interpreted", false, `${es.length} record(s) carry ext.${n}: their signatures, chain and `
        + `inclusion are checked above; what ext.${n} means is not checked${later}`, [], true);
    } else more++;   // a line each would bury the report
  }
  if (more)
    rep.check("not interpreted", false, `${more} more ext name(s), on records whose signatures, chain and inclusion `
      + `are checked above; what they mean is not checked${later}`, [], true);
  for (const [f, extra] of also)   // a check whose names no record carries reads what it reads beside them
    if (extra.length && !done.has(f)) await run(f);
}

/** Approvals by people and by agents, each on a line of its own. An agent's approval fails the line unless its run
 * holds the approval.request and policy.decision it answered, the signer called the request agent-eligible
 * (agent.eligible) and no approval.escalated or approval.revoked of it comes first, the decision has no provenance and
 * a complete provenance_state (or none: the signer leaves it out then), its approval needs no passkey, and the agent is
 * neither the requester nor the run's owner; with the policy snapshot of the decision's policy_hash in `policies` (the
 * bundle's, each named by its SHA-256), every rule the call was held by is an ask rule that permits agents and needs no
 * passkey (else a warning: bounds unchecked). Argument bounds are never checkable offline (salted commitments). */
function approvals(rep: Report, runs: Map<string, J[]>, policies: Map<string, Uint8Array>, floats: Floats) {
  let people = 0, agents = 0;
  const problems: string[] = [], unchecked: string[] = [];
  for (const rs of runs.values()) {
    const events: J[] = rs.map((r) => r.event);
    const ident = get(events[0], "type") === "run.registered" ? get(at(events[0], "data"), "identity") ?? {} : {};
    const owner = `${str(get(ident, "scheme"))}:${cut(str(get(ident, "subject")), 256)}`;
    const asked = new Map<J, J>(), decided = new Map<J, J>();
    for (const e of events) {
      if (e.type === "approval.request") asked.set(get(e.data, "approval_id"), e.data);
      if (e.type === "policy.decision" && has(e.data, "decision_id")) decided.set(e.data.decision_id, e.data);
    }
    const toPeople = new Set<J>();   // approval ids escalated or revoked so far: only people answer them
    for (const e of events) {
      const d = e.data;
      if (e.type === "approval.escalated" || e.type === "approval.revoked") toPeople.add(get(d, "approval_id"));
      if (e.type !== "approval" || get(d, "decision") !== "approve") continue;
      if (get(d, "approver_kind") !== "agent") { people++; continue; }
      agents++;
      const where = `seq ${e.seq}: ${cut(str(get(d, "approval_id")), 128)}`;
      const req = asked.get(get(d, "approval_id")) ?? {};
      const dec = decided.get(get(req, "decision_id"));
      if (dec === undefined) { problems.push(`${where}: its approval.request and policy.decision are not in the run`); continue; }
      const ai = get(d, "approver_identity") ?? {};
      if (get(get(req, "agent") ?? {}, "eligible") !== true)
        problems.push(`${where}: the signer did not route its approval.request to agents (agent.eligible)`);
      if (toPeople.has(get(d, "approval_id")))
        problems.push(`${where}: it was escalated or revoked before the agent approved it`);
      if (truthy(get(dec, "provenance")) || get(dec, "provenance_state", "complete") !== "complete")
        problems.push(`${where}: the decision's arguments carry provenance or it is incomplete`);
      if (get(req, "passkey") === true) problems.push(`${where}: a rule of the call needs a passkey`);
      if (get(d, "approver") === get(req, "requester") || `${str(get(ai, "scheme"))}:${cut(str(get(ai, "subject")), 256)}` === owner)
        problems.push(`${where}: the agent is the requester or the run's owner`);
      const hash = str(get(dec, "policy_hash")), snap = policies.get(hash);
      if (snap === undefined) {
        unchecked.push(`${where}: no policy snapshot of ${cut(hash, 80)}; export the run with the signer's config, which `
          + "bundles the policies its records cite");
        continue;
      }
      let asks: Map<J, J>, flags: Set<J>, listed: Set<J>, parseAsks: boolean;
      try {
        const pol = strictParseBytes(snap, floats);
        asks = new Map(list(get(pol, "ask", [])).map((r: J) => [at(r, "id"), r]));
        flags = new Set(list(get(pol, "flag", [])).map((r: J) => at(r, "id")));
        if (get(pol, "unknown_tools") === "flag") flags.add("TK-UNKNOWN-TOOL");
        listed = new Set(list(get(get(pol, "approval_agent") ?? {}, "rules") ?? []).filter((r: J) =>
          APPROVER_RULES.includes(r)));
        parseAsks = get(pol, "on_parse_error", "ask") === "ask";
      } catch {
        problems.push(`${where}: the policy snapshot is not a policy`);
        continue;
      }
      for (const rid of get(dec, "rule_ids") ?? []) {
        const approval = get(asks.get(rid) ?? {}, "approval") ?? {};
        // an AI approver's rule: one the policy's approval_agent lists (from the reviewed list), held as an ask there,
        // or TK-SHELL-PARSE where on_parse_error asks
        const ai = listed.has(rid) && (asks.has(rid) || rid === "TK-SHELL-PARSE" && parseAsks) && has(req, "ai");
        if (!flags.has(rid) && !ai && (!isObj(approval) || !has(approval, "agent") || approval.passkey === "required"))
          problems.push(`${where}: rule ${cut(str(rid), 64)} does not permit agents`);
      }
    }
  }
  if (!agents) return;   // a bundle without agent approvals keeps the report it always had
  rep.check("approvals by people", true, `${people} approval(s) answered by people`);
  rep.check("approvals by agents", !problems.length && !unchecked.length, found(problems, `${agents} approval(s) answered `
      + "by agents (model output); argument bounds are not checkable offline (salted commitments): audit one with "
      + "`tracekit signer reveal`" + (unchecked.length ? `; agent approval bounds unchecked for ${unchecked.length}` : ""),
    `${agents} approval(s) answered by agents`), (problems.length ? problems : unchecked).slice(0, 20), !problems.length);
}

/** The rules an operator's approval_agent may list (tracekit/policy2/compile.py APPROVER_RULES). */
export const APPROVER_RULES: J[] = ["TK-SHELL-PARSE", "TK-A062", "TK-A025"];

/** How long a person's answer counts as a precedent (tracekit/signer/pipeline.py PRECEDENT_S). */
export const PRECEDENT_S = 30 * 86400;

/**
 * The AI approver's records (docs/approvals.md#the-ai-approver), on a line of their own when the bundle has any: the
 * `ai` of approval requests, what AI answers relied on (`relied_on`), and its playbook, precedent and circuit-breaker
 * records. An AI yes that decided (an agent's `approval` that approves, of a request with `ai`) carries `relied_on`
 * with mode enforce, two answers that approve and a person's precedent, the request's policy hash, and no person's
 * rejection of a call like it; with the snapshot of the policy it names, none of the labels its run carried is one the
 * policy's approval_agent run bound names: those the signer says it read (`relied_on.labels`) and those the run's own
 * run.label records add and clear, replayed up to the yes and up to its consume. That is checked on a line of its own,
 * `AI run bound`, when any AI yes had a label either way, which also fails when the bundle has no readable snapshot of
 * the policy such a yes cites (a bundle can leave a snapshot out, never its signed records; a snapshot whose
 * approval_agent.run isn't an object can't be read). A precedent it names, when the bundle holds it, and any person's rejection the bundle holds of a call like it,
 * count as the signer counts them: a person's own answer (not a self-approval, not break-glass) to a request with the
 * same precedent key (its digest), tenant and requester, made in a run clean when asked and when answered (run_clean),
 * before the answer and at most PRECEDENT_S before it, not revoked as a precedent (precedent.revoked) before it. A
 * named precedent that doesn't count, or a rejection that does, fails the line; a named precedent the bundle doesn't
 * hold (often another run's) is counted, not checked.
 */
/**
 * The run bound (approval_agent.run.clean) of policy snapshot `snap`: [] when the policy has no approval_agent; null
 * when there is no snapshot or it can't be read, `run` included (not an object, its `clean` not a list of strings).
 */
function runBound(snap: Uint8Array | undefined, floats: Floats): string[] | null {
  let aa: J;
  try {
    if (!snap) return null;
    aa = get(strictParseBytes(snap, floats), "approval_agent") ?? null;
  } catch {
    return null;
  }
  if (aa !== null && !isObj(aa)) return null;
  const run = aa !== null && has(aa, "run") ? aa.run : {};
  const clean = isObj(run) ? (has(run, "clean") ? run.clean : []) : null;
  return Array.isArray(clean) && clean.every((c: J) => typeof c === "string") ? clean : null;
}

function aiApprovals(rep: Report, runs: Map<string, J[]>, policies: Map<string, Uint8Array>, floats: Floats) {
  const events: J[] = [...runs.values()].flatMap((rs) => rs.map((r) => r.event)).sort((a, b) => a.seq - b.seq);
  const asked = new Map<string, J>(), answered = new Map<string, J>(), gone = new Map<string, number>(), broken: string[] = [];
  const boundBroken: string[] = [];
  let yes = 0, shadow = 0, checked = 0, outside = 0, changes = 0, labelled = 0;
  const key = (tenant: J, id: J) => JSON.stringify([tenant ?? null, id ?? null]);
  // the labels each run's records add and clear, as of each record of note
  const carried = new Map<string, Set<string>>(), held = new Map<number, Set<string>>();
  const consumed = new Map<string, Set<string>>();
  for (const e of events) {
    const d = e.data, k = key(get(e, "tenant"), get(d, "approval_id"));
    const rk = key(get(e, "tenant"), get(e, "run_id"));
    if (!carried.has(rk)) carried.set(rk, new Set());
    const have = carried.get(rk)!;
    if (e.type === "run.label" && typeof get(d, "label") === "string") {
      if (get(d, "action") === "add") have.add(d.label); else have.delete(d.label);
    } else if (e.type === "approval") held.set(e.seq, new Set(have));
    else if (e.type === "approval.consumed" && !consumed.has(k)) consumed.set(k, new Set(have));
    if (e.type === "approval.request" && has(d, "ai")) asked.set(k, e);
    else if (e.type === "approval" && get(d, "approver_kind") !== "agent") answered.set(k, e);
    else if (["playbook.entry", "precedent.revoked", "approver.enabled", "approver.switched"].includes(e.type)) {
      changes++;
      if (e.type === "precedent.revoked" && !gone.has(k)) gone.set(k, e.seq);
    }
  }
  const when = (e: J) => Date.parse(e.ts) / 1000;
  /** Why person's answer `p` (to request `pa`) doesn't count as a precedent at AI answer `e`, or null. */
  const discounted = (p: J, pa: J, e: J): string | null => p.data.self_approved ? "was self-approved"
    : p.data.break_glass ? "was a break-glass answer"
    : !(pa.data.ai.clean && p.data.run_clean === true) ? "was made in a run that wasn't clean"
    : p.seq > e.seq ? "came after the answer"
    : when(e) - when(p) > PRECEDENT_S ? `is more than ${PRECEDENT_S / 86400} days older than the answer`
    : (gone.get(key(get(e, "tenant"), p.data.approval_id)) ?? e.seq) < e.seq
      ? "was revoked as a precedent before the answer" : null;
  for (const e of events) {
    const d = e.data;
    if (e.type === "approval.suggested" && has(d, "relied_on")) shadow++;
    if (!(e.type === "approval" && get(d, "approver_kind") === "agent" && get(d, "decision") === "approve")) continue;
    const mine = asked.get(key(get(e, "tenant"), get(d, "approval_id")));
    if (mine === undefined) continue;   // an agent approver bounded by argument fields, or a request outside the bundle
    yes++;
    const where = `seq ${e.seq}`, x = get(d, "relied_on");
    if (x === undefined || x.mode !== "enforce"
      || JSON.stringify((x.answers ?? []).map((a: J) => a.decision)) !== JSON.stringify(["approve", "approve"])) {
      broken.push(`${where}: an AI yes that decided without two answers that approve`);
      continue;
    }
    if (!x.precedents.approve.length || x.precedents.reject.length)
      broken.push(`${where}: an AI yes without a person's precedent, or with a person's rejection of a call like it`);
    if (x.policy_hash !== mine.data.policy_hash)
      broken.push(`${where}: an AI yes that cites policy ${x.policy_hash}, not the one its call was held under`);
    // the run bound of the policy it cites decides whether the labels the run carried let it answer: those the signer
    // read, and those the run's own records held at the yes and at its consume
    const ways: [string, Set<string>][] = [["that carried {}", new Set(x.labels)],
      ["whose records held {} at the yes", held.get(e.seq)!],
      ["whose records held {} at its consume", consumed.get(key(get(e, "tenant"), get(d, "approval_id"))) ?? new Set()]];
    if (ways.some(([, ls]) => ls.size)) {
      labelled++;
      const bound = runBound(policies.get(x.policy_hash), floats);
      if (bound === null) {
        const had = [...new Set(ways.flatMap(([, ls]) => [...ls]))].sort().join(", ");
        boundBroken.push(`${where}: an AI yes in a run that carried ${had}, under policy ${x.policy_hash}, whose `
          + "snapshot the bundle doesn't hold (or can't be read): export the run with its policy snapshots");
      } else {
        for (const [how, ls] of ways) {
          const met = [...ls].filter((l) => bound.includes(l)).sort();
          if (met.length) boundBroken.push(`${where}: an AI yes in a run ${how.replace("{}", met[0])}, which the `
            + "policy's run bound names");
        }
      }
    }
    for (const pid of x.precedents.approve) {
      const k = key(get(e, "tenant"), pid), p = answered.get(k), pa = asked.get(k);
      if (p === undefined || pa === undefined) { outside++; continue; }
      checked++;
      const why = p.data.decision !== "approve" ? "is no person's approval"
        : pa.data.ai.digest !== mine.data.ai.digest ? "is of another kind of call"
        : pa.data.requester !== mine.data.requester ? "is another requester's" : discounted(p, pa, e);
      if (why) broken.push(`${where}: precedent ${cut(str(pid), 64)} ${why}`);
    }
    for (const [k, p] of answered) {   // a rejection that counted, named or not
      const pa = asked.get(k), [tenant, pid] = JSON.parse(k);
      if (tenant === (get(e, "tenant") ?? null) && pa !== undefined && p.data.decision === "reject"
        && pa.data.ai.digest === mine.data.ai.digest && pa.data.requester === mine.data.requester
        && discounted(p, pa, e) === null)
        broken.push(`${where}: a person's rejection of a call like it (${cut(str(pid), 64)}) counted when the AI said yes`);
    }
  }
  if (!asked.size && !shadow && !changes) return;   // a bundle without the AI approver keeps the report it always had
  rep.check("AI approvals", !broken.length, `${yes} AI approval(s) that decided, each with two answers that agree and a `
    + `person's precedent (${checked} precedent(s) checked in this bundle, ${outside} in runs it doesn't hold); ${shadow} `
    + `shadow suggestion(s); ${changes} switch, playbook, precedent and circuit-breaker record(s)`,
    broken.slice(0, 20));
  if (labelled) {
    rep.check("AI run bound", !boundBroken.length, `${labelled} AI approval(s) in a run that carried a label, each read `
      + "against the run bound of the policy snapshot it cites", boundBroken.slice(0, 20));
  }
}

const CONTAINMENT = ["incident.opened", "incident.updated", "run.held", "run.quarantined", "run.resumed"];
const FIRES = ["policy.decision", "approval.consumed", "capture.gap", "trace.tamper", "refusal.summary",
  "reconcile.unexplained_effect"];
const RECOMPUTED = ["sequence", "limit", "denied_calls", "provenance", "executed_against_policy", "class_mismatch"];

/** [analyzes, replay_of, investigation] of a run's run.registered (nulls when it is not one). */
function about(rs: J[]): J[] {
  const e = at(rs[0], "event"), d = get(e, "type") === "run.registered" ? get(e, "data") : null;
  return ["analyzes", "replay_of", "investigation"].map((k) => truthy(d) ? get(d, k) : null);
}

/** Whether every run but one of the same tenant is a findings or replay run of that one. */
function aboutOne(runs: Map<string, J[]>): boolean {
  const all = [...runs.values()], main = all.filter((rs) => about(rs)[0] === null && about(rs)[1] === null);
  if (main.length !== 1) return false;
  const head = main[0][0].event;
  return all.every((rs) => rs === main[0] || same(get(rs[0].event, "tenant"), get(head, "tenant"))
    && about(rs).slice(0, 2).some((x) => same(x, get(head, "run_id"))));
}

/** ["scheme:subject", signer_isolation] of a run's run.registered (nulls when it is not one). */
function author(rs: J[]): J[] {
  const e = at(rs[0], "event"), d = get(e, "type") === "run.registered" ? get(e, "data") : {};
  const i = get(d, "identity");
  return [truthy(i) ? `${str(at(i, "scheme"))}:${str(at(i, "subject"))}` : null, get(d, "signer_isolation")];
}

/**
 * Signed findings (format 1.4, docs/format-v2.md §11): each `review` with `cites`, in a findings run, cites records of
 * the analysed run that are in the bundle with those hashes (else `reviews` fails), and is labelled by its author (the
 * findings run's registered identity), positive-only: independent only when the trust config's `analyzers` pins it;
 * self-asserted (a warning) when it is the analysed run's identity or either run's signer_isolation is same-user; else
 * unpinned. Without its analysed run: not counted, author not checked (`reviews counted`). No cites: imported.
 */
/** What is wrong with a signed finding's verdict `v` (VERDICT; its asserted model, families and window), or null. */
function verdictProblem(v: J): string | null {
  if (!isObj(v) || typeof v.rule !== "string" || !/^TK-[A-Z][0-9]{3}$/.test(v.rule)
      || !["kind", "severity"].every((k) => VERDICT[k].includes(get(v, k))))
    return "its verdict has no kind, rule and severity of a signed finding";
  const a = get(v, "asserted"), f = get(v, "families"), w = get(v, "window");
  const name = (x: J) => typeof x === "string" && /^[A-Za-z0-9._:/@+-]{1,128}$/.test(x);
  const seconds = (x: J) => typeof x === "number" && x >= 0;
  const checks: [string, boolean][] = [
    ["asserted", isObj(a) && name(get(a, "model")) && name(get(a, "version"))
      && typeof get(a, "prompt_hash") === "string" && /^sha256:[0-9a-f]{64}$/.test(str(get(a, "prompt_hash")))],
    ["families", isObj(f) && (get(f, "reviewer") === null || FAMILIES.includes(str(get(f, "reviewer"))))
      && Array.isArray(get(f, "agent")) && list(get(f, "agent")).every((x) => typeof x === "string" && FAMILIES.includes(x))],
    ["window", isObj(w) && seconds(get(w, "grace_s")) && seconds(get(w, "skew_s"))],
  ];
  const bad = [...Object.keys(VERDICT).filter((k) => has(v, k) && !VERDICT[k].includes(v[k])),
    ...checks.filter(([k, ok]) => has(v, k) && !ok).map(([k]) => k)];
  return bad.length ? `its verdict's ${bad.join(", ")} is not what a signed finding holds` : null;
}

function checkReviews(rep: Report, runs: Map<string, J[]>, pinned: string[]) {
  const byId = new Map<J, J[]>([...runs.values()].map((rs) => [get(rs[0].event, "run_id"), rs]));
  const labels: string[] = [], problems: string[] = [], selfs: string[] = [], uncounted: string[] = [];
  const hashesOf = new Map<J, Map<J, J>>();   // analysed run id -> {run_seq: record hash}, built once
  let total = 0;
  for (const rs of runs.values()) {
    const reviews = rs.map((r) => r.event).filter((e) => get(e, "type") === "review");
    const signed = reviews.filter((e) => has(at(e, "data"), "cites"));
    total += reviews.length;
    extend(labels, Array(reviews.length - signed.length).fill("imported"));
    if (!signed.length) continue;
    for (const e of signed) {
      const why = verdictProblem(get(at(e, "data"), "verdict"));
      if (why) problems.push(`seq ${e.seq}: ${why}`);
    }
    const rid = cut(str(get(rs[0].event, "run_id")), 128), analyzes = about(rs)[0];
    if (analyzes === null) {
      extend(problems, signed.map((e) => `seq ${e.seq}: a signed finding outside a findings run`));
      continue;
    }
    const target = byId.get(analyzes);
    if (!target) {
      extend(labels, Array(signed.length).fill("author not checked"));
      uncounted.push(`findings run ${rid}: run ${cut(str(analyzes), 128)} is not in the bundle`);
      continue;
    }
    if (!hashesOf.has(analyzes)) hashesOf.set(analyzes, new Map(target.map((r) => [get(r.event, "run_seq"), r.hash])));
    const hashes = hashesOf.get(analyzes)!;
    for (const e of signed)
      for (const c of list(at(e.data, "cites")))
        if (hashes.get(at(c, "run_seq")) !== at(c, "hash"))
          problems.push(`seq ${e.seq}: cites run_seq ${str(c.run_seq)} of run ${cut(str(analyzes), 128)}, `
            + (hashes.has(c.run_seq) ? "whose hash differs" : "which it does not have"));
    const [mine, isolation] = author(rs), [theirs, theirIsolation] = author(target);
    let label;
    if (mine === theirs || [isolation, theirIsolation].includes("same-user")) {
      label = "self-asserted";
      selfs.push(`findings run ${rid}: ` + (mine === theirs
        ? `its author ${cut(str(mine), 256)} is the analysed run's identity`
        : "the signer runs as the same user as a client (signer_isolation same-user)"));
    } else label = pinned.includes(mine) ? "independent" : `unpinned author ${cut(str(mine), 256)}`;
    extend(labels, Array(signed.length).fill(label));
  }
  if (total) {
    const said = `${total} review(s): ` + count(labels).map(([k, n]) => `${n} ${k}`).join(", ");
    rep.check("reviews", !problems.length && !selfs.length, found(problems, said, said),
      (problems.length ? problems : selfs).slice(0, 20), !problems.length);
    const verdicts = [...runs.values()].flatMap((rs) => rs.map((r) => r.event))   // signed findings only
      .filter((e) => get(e, "type") === "review" && has(at(e, "data"), "cites")).map((e) => get(e.data, "verdict"));
    const sev = count(verdicts.filter((v) => isObj(v) && get(v, "kind") === "finding")
      .map((v) => cut(str(get(v, "severity")), 16)));
    const n = sev.reduce((a, [, k]) => a + k, 0), cov = verdicts.filter((v) => isObj(v) && get(v, "kind") === "coverage").length;
    rep.findings = `${n} finding(s)` + (n ? " (" + SEVERITIES.flatMap((s) => sev.filter(([k]) => k === s))
      .map(([k, c]) => `${c} ${k}`).join(", ") + ")" : "") + (cov ? ` and ${cov} coverage review(s)` : "") + "; "
      + count(labels).map(([k, c]) => `${c} ${k}`).join(", ") + " (an opinion of the run, not its integrity)";
  }
  if (uncounted.length)
    rep.check("reviews counted", false, `${labels.filter((l) => l === "author not checked").length} signed finding(s) not `
      + "counted: export the analysed run with `tracekit export --v2 --run <run> --with-findings` to check their citations",
    uncounted.slice(0, 20), true);
}

/** The `constraints` line, as verify/v2.py's _constraints: live constraints added, and the calls they held, each an
 * ask after one in its run. */
function checkConstraints(rep: Report, runs: Map<string, J[]>) {
  let added = 0, held = 0;
  const problems: string[] = [];
  for (const rs of runs.values()) {
    let seen = false;
    for (const r of rs) {
      const e = r.event;
      if (get(e, "type") === "constraint.added") {
        added++;
        seen = true;
      } else if (get(e, "type") === "policy.decision" && Array.isArray(get(at(e, "data"), "rule_ids"))
        && get(e.data, "rule_ids").includes("TK-CONSTRAINT")) {
        held++;
        const decision = get(e.data, "decision");
        if (!seen || decision !== "ask")
          problems.push(`seq ${e.seq}: a ${cut(str(decision), 16)} held by TK-CONSTRAINT `
            + (!seen ? "before any constraint.added in its run" : "is no ask"));
      }
    }
  }
  if (added || held)
    rep.check("constraints", !problems.length, found(problems, `${added} live constraint(s) added; ${held} call(s) held `
      + "by them", "the calls held by live constraints"), problems.slice(0, 20));
}

/** The `incidents` line, as verify/v2.py's _incidents: cited records, incidents recomputed from their run under the
 * bundled compiled policy (`policies`, by policy_hash), responses honoured. */
function checkIncidents(rep: Report, runs: Map<string, J[]>, policies: Map<string, Uint8Array>, floats: Floats) {
  const byRun = new Map<J, J[]>([...runs.values()].map((rs) => [get(rs[0].event, "run_id"), rs.map((r) => r.event)]));
  if (![...byRun.values()].some((es) => es.some((e) => CONTAINMENT.includes(get(e, "type"))))) return;
  const problems: string[] = [], pointers = new Set<string>(), opened = new Set<string>(), unbundled = new Set<string>();
  let checked = 0;
  for (const es of byRun.values()) for (const e of es) if (e.type === "incident.opened") opened.add(e.data.incident_id);
  for (const [rid, events] of byRun) {
    const mine: J[] = [];
    for (const e of events) {
      const d = e.data;
      if (!["incident.opened", "incident.updated"].includes(e.type)) continue;
      for (const c of list(d.cites)) {
        const cited = byRun.get(c.run_id);
        if (cited && (c.run_seq >= cited.length || !FIRES.includes(cited[c.run_seq].type)))
          problems.push(`seq ${e.seq}: incident ${d.incident_id} cites ${cut(c.run_id, 128)} run_seq ${c.run_seq}, which is `
            + "not a record that fires a trigger");
      }
      if (e.type === "incident.updated") continue;
      if (d.trigger === "detector_unavailable") {
        const c = d.cites.length === 1 ? d.cites[0] : {}, cited = byRun.get(c.run_id) ?? [];
        const ok = (c.run_seq ?? cited.length) < cited.length && cited[c.run_seq].type === "policy.decision"
          && cited[c.run_seq].data.detect?.state === "unavailable";
        if (ok) checked++;
        else problems.push(`seq ${e.seq}: incident ${d.incident_id} (detector_unavailable) cites no decision whose detection `
          + "state was unavailable");
      } else if (d.scope.kind === "run" && RECOMPUTED.includes(d.trigger) && d.cites.every((c: J) => c.run_id === rid))
        mine.push(e);
    }
    const hashes = new Set(events.filter((e) => e.type === "policy.decision").map((e) => get(e.data, "policy_hash")));
    let det: Detector | null = null;
    if (mine.length && hashes.size === 1) {
      const h = str([...hashes][0]), data = policies.get(h);
      if (!data) unbundled.add(cut(h, 80));
      else det = new Detector(strictParseBytes(data, floats));
      if (det) {
        const st = Detector.state(), expected: J[] = [], key = (d: J) => JSON.stringify([d.trigger, d.rule_ids,
          d.cites.map((c: J) => [c.run_id, c.run_seq]), d.mode]);
        for (const e of events) {
          if (mine.includes(e)) {
            const i = expected.findIndex((x) => key(x) === key(e.data));
            if (i >= 0) {
              const [hit] = expected.splice(i, 1);
              checked++;
              if (hit.mode === "enforce" && hit.would.length && !list(e.data.actions).length && !has(e.data, "reason"))
                problems.push(`seq ${e.seq}: incident ${e.data.incident_id} (${e.data.trigger}) is enforced under policy `
                  + `${cut(h, 80)} but records no response (${hit.would.join(", ")}) and no reason`);
            } else problems.push(`seq ${e.seq}: incident ${e.data.incident_id} (${e.data.trigger}) does not follow from the `
              + `run's records under policy ${cut(h, 80)}`);
          }
          expected.push(...det.observe(st, e).filter(([t]) => t === "incident.opened").map(([, d]) => d));
        }
      }
    }
    extend(problems, honoured(events, pointers));
  }
  const n = opened.size + [...pointers].filter((p) => !opened.has(p)).length;
  rep.check("incidents", !problems.length, found(problems, `${n} incident(s): ${checked} checked against the bundle, `
    + `${n - checked} signer-asserted (operator, cross-run, under several policies, or under a policy not in the bundle)`,
  `${n} incident(s)`), problems.slice(0, 20));
  if (unbundled.size)
    rep.check("incident policies", false, `${unbundled.size} cited policy(ies) not in the bundle: their incidents are `
      + "signer-asserted, not recomputed (export the run with the signer's config, which bundles the policies its "
      + "records cite)", [...unbundled].sort(byCodePoint).slice(0, 20), true);
}

/** The `run labels` line, as verify/v2.py's _labels: each run's labels replayed under the compiled policies of the
 * policy_hashes its decisions name (the bundle's or the trust config's), each record under its own; an inherited one
 * signer-asserted; a `label policies` warning for each policy a decision names that neither carries. */
function checkLabels(rep: Report, runs: Map<string, J[]>, policies: Map<string, Uint8Array>, floats: Floats) {
  let problems: string[] = [];
  const unbundled = new Set<string>(), inherited: [string, string, J][] = [], budget = new Budget();
  const refused = new Map<string, [string, string]>();   // what verify/v2.py's _labels refuses, by policy and rule
  let checked = 0, asserted = 0;
  for (const rs of runs.values()) {
    const events = rs.map((r) => r.event).filter((e) => isObj(e) && isObj(e.data));
    const marked = events.some((e) => e.type === "run.label" || e.type === "policy.decision"
      && Object.hasOwn(e.data, "run_labels"));
    const hashes = new Set(events.filter((e) => e.type === "policy.decision" && Object.hasOwn(e.data, "policy_hash"))
      .map((e) => str(e.data.policy_hash)));
    for (const h of hashes) if (!policies.has(h)) unbundled.add(cut(h, 80));
    if (!hashes.size || [...hashes].some((h) => !policies.has(h))) {
      if (marked) asserted++;
      continue;
    }
    const srcs = new Map([...hashes].sort(byCodePoint).map((h) => [h, new Sources(strictParseBytes(policies.get(h)!, floats))]));
    for (const [h, src] of srcs)
      for (const rid of src.refused.keys()) refused.set(JSON.stringify([cut(h, 80), cut(str(rid), 64)]), [cut(h, 80), cut(str(rid), 64)]);
    if (marked || [...srcs.values()].some((src) => src.tracked.size)) {
      checked++;
      try {
        extend(problems, runLabels(events, srcs, inherited, budget));
      } catch (e) {
        if (!(e instanceof Spent)) throw e;
        problems.push(`${e.message}: the rest of the bundle's runs weren't replayed`);
        break;
      }
    }
  }
  problems = [...refused.values()].sort(([a, b], [c, d]) => byCodePoint(a, c) || byCodePoint(b, d))
    .map(([h, rid]) => `policy ${h}: ${rid} reads the labels with a pattern the signer would refuse (outside the RE2 `
      + "subset check_pattern accepts, or too large): not replayed").concat(problems);
  if (checked || asserted)
    rep.check("run labels", !problems.length, found(problems, `${checked} run(s) replayed under their policies, `
      + `${asserted} signer-asserted (under a policy not in the bundle)`
      + (inherited.length ? `; ${inherited.length} label(s) inherited from another run of the requester, `
        + "signer-asserted (that run's bundle shows its add)" : ""), "run labels"),
    problems.slice(0, 20));
  if (unbundled.size)
    rep.check("label policies", false, `${unbundled.size} policy(ies) neither in the bundle nor the trust config: the `
      + "labels of the runs decided under them are signer-asserted, not replayed, so one a signer left out wouldn't "
      + "show (export the run with the signer's config, which bundles the policies its records cite, or add the "
      + "policy's text to the trust config's `policies`)", [...unbundled].sort(byCodePoint).slice(0, 20), true);
}

/** The policy-liveness check (#1367, verify/v2.py's _policy_binding): whether each policy.decision names the
 * (policy_hash, engine) actually bound at that point in its own run's chain, not just a policy_hash that happens to
 * exist somewhere. The active binding comes from this run's own ext policy.bound records (format 1.9, the signer
 * writes one at a run's first decision and again whenever the policy live at a decision differs from the one last
 * bound), in run_seq order; nothing outside this one run's chain is needed. A decision before any binding is
 * unverifiable for this check alone, never silently read as matching, and never changes the bundle's integrity
 * verdict or exit code the way a real mismatch does: that is its own, separate, failing check, nor is it a warning
 * (an ext name is not critical). */
function checkPolicyBinding(rep: Report, runs: Map<string, J[]>) {
  let verified = 0, unverifiable = 0;
  const mismatches: string[] = [];
  for (const [name, rs] of runs) {
    const events = rs.map((r) => r.event).filter((e) => isObj(e) && isObj(e.data));
    let active: [unknown, unknown] | null = null;
    for (const e of events) {
      const d = e.data, t = e.type;
      if (t === "ext" && d.name === "policy.bound" && Object.hasOwn(d, "policy_hash") && Object.hasOwn(d, "engine")) {
        active = [d.policy_hash, d.engine];
      } else if (t === "policy.decision" && Object.hasOwn(d, "policy_hash")) {
        const seen: [unknown, unknown] = [d.policy_hash, d.engine ?? null];
        if (active === null) {
          unverifiable++;
        } else if (seen[0] !== active[0] || seen[1] !== active[1]) {
          mismatches.push(`${cut(name, 80)} seq ${e.seq}: decision names ${cut(str(seen[0]), 80)}/${seen[1]}, `
            + `${cut(str(active[0]), 80)}/${active[1]} was bound`);
        } else {
          verified++;
        }
      }
    }
  }
  if (verified || mismatches.length)
    rep.check("policy binding", !mismatches.length,
      found(mismatches, `${verified} decision(s) matched the policy bound at that point`, "policy binding"),
      mismatches.slice(0, 20));
  if (unverifiable)
    rep.check("policy binding (unverifiable)", true,
      `${unverifiable} decision(s) with no ext policy.bound before them: a bundle from before this ext name `
      + "existed, or a run whose first decision an older signer or verifier made, reads as unverifiable for this "
      + "one check, not as a failure", []);
}

/** The problems of one run's records with the holds and quarantines they record (verify/v2.py's _honoured). */
function honoured(events: J[], pointers: Set<string>): string[] {
  const problems: string[] = [], flight = new Set<string>(), asked = new Map<string, J>(), consumed = new Set<J>();
  const due = new Map<string, [J, string]>();
  let held: J[] = [], quarantined: J = null;
  const state = () => quarantined ? "quarantined" : "held";
  const unfollowed = () => [...due].map(([i, [seq, a]]) => `seq ${seq}: incident ${i} enforces ${a} on this run, which `
    + "no run.held or run.quarantined follows");
  for (const e of events) {
    const t = e.type, d = e.data, where = `seq ${e.seq}`, on = quarantined || held.join(" and ");
    if (t === "policy.decision" && due.size && !quarantined) {   // an enforced response is written before the next call
      extend(problems, unfollowed());
      due.clear();
    }
    if (t === "incident.opened" && d.scope.kind === "run" && d.scope.id === str(e.run_id).slice(0, 256)
      && Object.keys(d.scope).length === 2 && d.actions.some((a: J) => a === "hold" || a === "quarantine"))
      due.set(d.incident_id, [e.seq, d.actions.includes("quarantine") ? "quarantine" : "hold"]);
    else if (t === "run.held" || t === "run.quarantined") {
      pointers.add(d.incident_id);
      due.delete(d.incident_id);
      for (const x of d.in_flight ?? []) flight.add(x.decision_id);
      if (t === "run.quarantined") [quarantined, held] = [d.incident_id, []];
      else if (!quarantined && !held.includes(d.incident_id)) held.push(d.incident_id);
    } else if (t === "run.resumed") {
      held = held.filter((i) => i !== d.incident_id);
      if (JSON.stringify([...(d.held_by ?? held)].sort()) !== JSON.stringify([...held].sort()))
        problems.push(`${where}: run.resumed says ${d.held_by.join(" and ") || "no incident"} still holds the run, its `
          + `records ${held.join(" and ") || "none"}`);
    } else if (t === "policy.decision" && on && (quarantined ? d.decision !== "deny"
      : d.decision !== "deny" && (d.decision !== "ask" || !held.includes(d.incident_id ?? null))))
      problems.push(`${where}: ${d.decision} while the run is ${state()} by incident ${on}`);
    else if (t === "approval.request") {
      asked.set(d.approval_id, d.incident_id ?? null);
      if (quarantined || held.length && !held.includes(d.incident_id ?? null))
        problems.push(`${where}: an approval asked while the run is ${state()} by incident ${on}, not as its held call`);
    } else if (t === "approval" && asked.get(d.approval_id ?? null) && d.decision === "approve" && (
      d.approver_kind === "agent" || d.self_approved || !Object.hasOwn(d, "person")
      && !Object.hasOwn(d.approver_identity ?? {}, "person") || (d.incident_id ?? null) !== asked.get(d.approval_id)))
      problems.push(`${where}: a held call approved by other than a person, or without its incident id`);
    else if (t === "approval.consumed") {
      if (quarantined || held.length && !held.includes(asked.get(d.approval_id) ?? null))
        problems.push(`${where}: an approval consumed while the run is ${state()} by incident ${on}`);
      else if (asked.get(d.approval_id)) consumed.add(e.tool_call_id ?? null);
    } else if (t === "tool.result" && on && !flight.has(d.decision_id) && (quarantined || !consumed.has(e.tool_call_id ?? null)))
      problems.push(`${where}: a result while the run is ${state()} by incident ${on}, of a call neither in flight then nor `
        + "approved by a person for it");
  }
  if (!quarantined) extend(problems, unfollowed());
  return problems;
}

/** §4: null when `r` is a v2 record signed by one of `keys` (SPKI DER) with an allowed algorithm that is the key's own,
 * else why not. `floats`: where the parser read number tokens with a fraction or exponent (`v` is the integer 2). */
export async function verifyRecord(r: J, keys: Uint8Array[], algs: string[], floats?: Floats): Promise<string | null> {
  return verifyRecordWithKeys(r, keys, algs, floats);
}

async function verifyRecordWithKeys(r: J, keys: Uint8Array[] | Map<string, Uint8Array>, algs: string[],
  floats?: Floats): Promise<string | null> {
  if (!isObj(r) || Object.keys(r).length !== 6 || !["v", "event", "hash", "alg", "kid", "sig"].every((k) => Object.hasOwn(r, k))
      || !same(r.v, 2) || floats?.get(r)?.has("v") || !isObj(r.event)
      || !["hash", "alg", "kid", "sig"].every((k) => typeof r[k] === "string"))
    return "not a v2 record";
  let h: string;
  try {
    h = "sha256:" + await sha256hex(bytes(canonicalize(r.event)));
  } catch (e) {
    return `event is not canonical JSON: ${(e as Error).message}`;
  }
  if (r.hash !== h) return "hash does not match the event";
  if (!algs.includes(r.alg)) return `algorithm ${repr(r.alg)} is not allowed`;
  let key: Uint8Array | undefined;
  if (keys instanceof Map) key = keys.get(r.kid);
  else for (const k of keys) if (await spkiKid(k) === r.kid) key = k;
  if (!key) return "unknown kid";
  if (keyAlg(key) !== r.alg) return `algorithm ${repr(r.alg)} is not the key's algorithm`;
  let sig: Uint8Array;
  try {
    sig = b64decode(r.sig);
  } catch {
    return "sig is not base64";
  }
  const ev = r.event;
  const message = canonicalize({
    alg: r.alg,
    hash: h,
    kid: r.kid,
    log_id: Object.hasOwn(ev, "log_id") ? ev.log_id : null,
    prev_hash: Object.hasOwn(ev, "prev_hash") ? ev.prev_hash : null,
    run_id: Object.hasOwn(ev, "run_id") ? ev.run_id : null,
    run_prev_hash: Object.hasOwn(ev, "run_prev_hash") ? ev.run_prev_hash : null,
    run_seq: Object.hasOwn(ev, "run_seq") ? ev.run_seq : null,
    seq: Object.hasOwn(ev, "seq") ? ev.seq : null,
    t: "tracekit.record.v2",
    tenant: Object.hasOwn(ev, "tenant") ? ev.tenant : null,
  });
  return await verifyV2(r.alg, key, bytes(message), sig) ? null : "bad signature";
}

/** §7: the run-set line (COMPLETE or INCOMPLETE) and the log tail line. Returns the (seq, hash) of every key.retire the
 * range points to, the highest seq it points to when it starts at registry size 0 (else -1), the pinned cosignatures of
 * each registry note, and the records of registry/records.jsonl it checked, each the one its leaf points to. */
async function checkRunSet(rep: Report, rs: J, jsonl: (n: string) => J[], file: (n: string) => Uint8Array, trust: Trust,
  witnesses: Map<string, string>, origin: string, size: number, runs: Map<string, J[]>,
  included: (r: J) => Promise<boolean>, checkRecord: (r: J, p: string[]) => Promise<void>, floats: Floats,
): Promise<[[number, string][], number, [string, bigint][][], J[]]> {
  const problems: string[] = [], tsalt = b64decode(at(rs, "tenant_salt"));
  const lo = at(rs, "from"), hi = at(rs, "to"), regOrigin = await registryOrigin(origin, tsalt);
  // a bound as the reference prints it: 2.0 when its token had a fraction or exponent
  // lean: integral floats below 1e16 only; Python's repr of others (1e+16, 1e-05) differs from JavaScript's
  const bound = (k: string, v: J) => floats.get(rs)?.has(k) && Number.isInteger(v) && Math.abs(v) < 1e16 ? `${v}.0` : str(v);
  const span = `registry ${bound("from", lo)}..${bound("to", hi)}`;
  if (![lo, hi].every((n) => Number.isSafeInteger(n)) || floats.get(rs)?.has("from") || floats.get(rs)?.has("to")) {
    rep.check("run-set", false, `INCOMPLETE, ${span}`, ["the registry range is not two integers"]);
    return [[], -1, [], []];
  }
  // the registry notes are signed by the record log's own pinned key, under the registry origin
  const vkeys: string[] = [];
  for (const k of trust.logs) {
    const p = await parseVkey(k);
    if (p.name === origin) vkeys.push(await vkey(regOrigin, p.type, p.pub));
  }
  const roots = new Map<number, Uint8Array>(), regCosigs: [string, bigint][][] = [];
  for (const n of [...new Set([num(lo), num(hi)])].filter((n) => n !== 0).sort((a, b) => a - b)) {
    let got: J;
    try {
      const note = await openNote(file(`checkpoints/registry-${n}.note`), vkeys, [...witnesses.keys()],
        trust.logs.length > 0);
      got = note.size;
      roots.set(n, note.root);
      regCosigs.push(note.cosigs);
      if (note.unchecked) rep.unsupport("SLH-DSA-SHA2-128s checkpoint signature");
      if (note.cosigs.length < trust.witnesses_required)
        problems.push(`registry checkpoint at size ${n}: ${note.cosigs.length} pinned cosignature(s), `
          + `${trust.witnesses_required} required`);
    } catch (e) {
      got = `unusable (${errorText(e)})`;
    }
    if (got !== n) problems.push(`registry checkpoint at size ${n}: ${got}`);
  }
  if (problems.length || !(0 <= lo && lo <= hi) || hi === 0) {
    rep.check("run-set", false, `INCOMPLETE, ${span}`, problems.length ? problems : [`bad registry range ${lo}..${hi}`]);
    return [[], -1, regCosigs, []];
  }
  if (0 < lo && lo < hi && !await verifyConsistency(lo, hi, roots.get(lo)!, roots.get(hi)!, list(at(rs, "consistency")).map(b64decode)))
    problems.push(`registry checkpoint ${lo} is not a prefix of ${hi}`);
  else if (!(0 < lo && lo < hi) && !same(at(rs, "consistency"), []))   // a range from 0, or empty, has no consistency proof
    problems.push(`a consistency proof for registry ${lo}..${hi}, which has none`);
  const leaves = list(at(rs, "leaves"));
  const lines = jsonl("registry/records.jsonl"), pointed: J[] = [];
  if (leaves.length !== hi - lo) problems.push(`${hi - lo} leaves in ${lo}..${hi}, ${leaves.length} in the bundle: a leaf is missing`);
  if (lines.length !== leaves.length)   // §9: the record each leaf points to, in leaf order, and nothing else
    problems.push(`${lines.length} record(s) in registry/records.jsonl for ${leaves.length} leaves: one per leaf, in leaf order`);
  const registered = new Map<J, J>(), finals = new Map<J, J>(), retired: [number, string][] = [], targets = new Set<string>();
  const gaps = new Map<string, number>();
  let closed: J = null, tenant: J = null, top = -1;
  for (const [j, x] of leaves.slice(0, hi - lo).entries()) {
    const i = lo + j, leaf = b64decode(at(x, "leaf"));
    if (!await verifyInclusion(i, hi, await leafHash(leaf), list(at(x, "inclusion")).map(b64decode), roots.get(hi))) {
      problems.push(`leaf ${i} is not in the registry tree of size ${hi}`);
      continue;
    }
    const { type, runHash: rh, logId, seq, hash } = parseLeaf(leaf);
    top = Math.max(top, seq);   // the registry note proves the leaf, whatever record the bundle has for it
    const r = j < lines.length ? lines[j] : null, e = r && truthy(r) ? at(r, "event") : r;
    if (r === null || !same(at(e, "seq"), seq) || at(r, "hash") !== hash || at(e, "type") !== type || at(e, "log_id") !== logId || !await included(r)
        || !equal(await runHash(tsalt, text(at(e, "run_id"))), rh)
        || !SIGNER_LEAVES.includes(type) && tenant !== null && !same(tenant, at(e, "tenant"))) {
      problems.push(`leaf ${i} points to a missing or different record (seq ${seq})`);
      continue;
    }
    await checkRecord(r, problems);
    pointed.push(r);
    if (type === "run.registered" || type === "run.final") targets.add(await runName(at(e, "tenant"), e.run_id));
    if (type === "run.registered") {   // one per run: a second is a second run under its name, which counting by name hides
      tenant = e.tenant;
      if (registered.has(e.run_id)) problems.push(`a second run.registered for run ${repr(cut(e.run_id, 200))} (seq ${seq})`);
      registered.set(e.run_id, r);
    } else if (type === "run.final") {
      tenant = e.tenant;
      if (finals.has(e.run_id)) problems.push(`a second run.final for run ${repr(cut(e.run_id, 200))} (seq ${seq})`);
      finals.set(e.run_id, r);
    } else if (type === "key.retire") retired.push([seq, hash]);
    else if (type === "log.closed") closed = e;
    else {
      const k = at(at(e, "data"), "kind");
      gaps.set(k, (gaps.get(k) ?? 0) + 1);
    }
  }
  for (const [runId, final] of finals) {
    const recs = runs.get(await runName(tenant, runId));
    if (!recs?.length || at(recs.at(-1), "hash") !== at(final, "hash")
        || registered.has(runId) && at(recs[0], "hash") !== at(registered.get(runId), "hash"))
      problems.push(`run ${repr(cut(runId, 200))} is final in the range but its records are not in the bundle`);
  }
  for (const [runId, reg] of registered) {   // an open run in the bundle starts with its run.registered in the range
    const recs = runs.get(await runName(tenant, runId));
    if (!finals.has(runId) && recs?.length && at(recs[0], "hash") !== at(reg, "hash"))
      problems.push(`run ${repr(cut(runId, 200))} is registered in the range by a record that is not its first`);
  }
  if ([...runs.values()].some((rs) => !same(get(at(rs[0], "event"), "tenant"), tenant)))
    problems.push("a run in the bundle is not of the run-set's tenant");
  const untargeted = [...runs.keys()].filter((n) => !targets.has(n)).length;
  if (untargeted > 1) problems.push(`${untargeted} runs in the bundle, but only the selected run may be in no leaf of the range`);
  if (truthy(closed) && size > num(at(at(closed, "data"), "final_seq")) + 1)
    problems.push(`records after log.closed at seq ${str(at(closed, "seq"))}`);
  const counted = [...gaps].sort(byKey).map(([k, n]) => `${k} ${n}`).join(", ");
  const named = tenant === null ? "" : ` of tenant ${repr(cut(tenant, 64))}`;
  const open = [...registered.keys()].filter((k) => !finals.has(k)).length;
  rep.check("run-set", !problems.length, !problems.length ? `COMPLETE, ${span}${named} (${registered.size} runs registered, `
    + `${finals.size} final, ${open} open` + (gaps.size ? `; tenant-level gaps: ${counted}` : "") + ")" : `INCOMPLETE, ${span}`,
  problems);
  // a run registered before the range has its run.registered leaf there, which no line here checks
  if (lo > 0) rep.check("run-set", false, "registrations before the range aren't checked",
    ["check a run-set from 0 or run `tracekit monitor`"], true);
  if (gaps.size) rep.check("tenant-level gaps", false, `${[...gaps.values()].reduce((a, b) => a + b, 0)} in the range: ${counted}`,
    [], true);
  rep.check("log tail", truthy(closed), truthy(closed) ? `none: log.closed at seq ${str(closed.seq)} is the last record`
    : `records after tree size ${size} are unproven (no log.closed in the range)`, [], true);
  return [retired, lo === 0 ? top : -1, regCosigs, pointed];
}

/** A run's part: the run's file name, the part's number (tracekit/bundle_v2.py PART). */
const PART = /^(runs\/.+)\.part-([0-9]+)\.jsonl$/;

/** {run file: its entries in order} of a bundle's `names`: the run's file, runs/<id>.jsonl, or its parts,
 * runs/<id>.part-0001.jsonl, ..., whose records read in that order are the run's (format-v2.md §9). */
export function runFiles(names: Iterable<string>): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const n of [...names].filter((x) => x.startsWith("runs/")).sort()) {
    const m = PART.exec(n), run = m ? `${m[1]}.jsonl` : n;
    if (!out.has(run)) out.set(run, []);
    out.get(run)!.push(n);
  }
  return out;
}

/** What is wrong with the parts of `run` (runFiles): `names`, its files in order, and `pieces`, their records. A run in
 * one file has none; one in parts has part-0001 to part-n and no other file, each holding records, each one's first
 * record the successor of the last of the part before it. */
function parted(run: string, names: string[], pieces: J[][]): string[] {
  if (names.length === 1 && names[0] === run) return [];
  const stem = run.slice(0, -".jsonl".length), digits = names.filter((n) => n !== run).map((n) => [n, PART.exec(n)![2]]);
  const numbered = new Set(digits.filter(([, d]) => d.length === 4 && d !== "0000").map(([, d]) => Number(d)));
  const gaps: number[] = [];
  for (let i = 1; i < Math.max(0, ...numbered); i++) if (!numbered.has(i)) gaps.push(i);
  const held = names.map((n, i) => [n, pieces[i]] as const).filter(([, p]) => p.length);
  return [
    ...names.includes(run) ? [`${run} and ${names[1]}: one run in one file and in parts`] : [],
    ...digits.filter(([, d]) => d.length !== 4 || d === "0000").map(([n]) => `${n}: not a part's name (part-0001, part-0002, ...)`),
    ...gaps.length ? [`${stem}.part-${String(gaps[0]).padStart(4, "0")}.jsonl is missing`
      + (gaps.length > 1 ? `, and ${gaps.length - 1} more part(s)` : "")] : [],
    ...names.filter((_, i) => !pieces[i].length).map((n) => `${n} holds no records`),
    ...held.slice(1).flatMap(([b, y], i) => same(get(at(y[0], "event"), "run_prev_hash"), at(held[i][1].at(-1), "hash"))
      ? [] : [`${b} does not continue ${held[i][0]}`]),
  ];
}

const runName = async (tenant: J, runId: J) => `runs/${(await sha256hex(bytes(`${str(tenant)}/${str(runId)}`))).slice(0, 32)}.jsonl`;

const LEVELS = ["dev", "local", "witnessed"];

function level(cosigs: [string, bigint][], witnesses: Map<string, string>, trust: Trust) {
  const independent = cosigs.filter(([k]) => witnesses.get(k) !== "operator").length;
  return independent >= Math.max(1, trust.witnesses_required) ? "witnessed" : cosigs.length ? "local" : "dev";
}

/** dev: no pinned witness cosigned, or a self-approval in the run; local: only operator-run ones; witnessed: enough
 * independent ones. A run-set's registry notes cap the level by the same rule. */
async function assurance(origin: string, cosigs: [string, bigint][], witnesses: Map<string, string>, trust: Trust,
  algs: Set<string>, selfApproved: boolean, registryNotes: [string, bigint][][], selfCleared = false) {
  let hybrid = false;
  for (const k of trust.logs) {
    const p = await parseVkey(k);
    hybrid ||= p.name === origin && p.type === HYBRID;
  }
  const times = cosigs.filter(([k]) => witnesses.get(k) !== "operator").map(([, ts]) => ts);
  let lvl = selfApproved || selfCleared ? "dev" : level(cosigs, witnesses, trust);
  let capped: string | null = registryNotes.map((c) => level(c, witnesses, trust))
    .reduce((a, b) => LEVELS.indexOf(b) < LEVELS.indexOf(a) ? b : a, "witnessed");
  if (LEVELS.indexOf(capped) < LEVELS.indexOf(lvl)) lvl = capped;
  else capped = null;
  const cosigned = [...cosigs].sort((a, b) => a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)
    .map(([k, ts]) => `${k.split("+")[0]} (${witnesses.get(k)}) at ${fmt(ts)}`).join(", ");
  return `${lvl}; records ${[...algs].sort(byCodePoint).join("+")}; checkpoint ${hybrid ? "Ed25519 + SLH-DSA-SHA2-128s" : "Ed25519 only"} `
    + `(${origin})` + (cosigned ? `; cosigned ed25519 by ${cosigned}` : "; no witness cosignature")
    + (times.length ? `; earliest independent anchor ${fmt(times.reduce((a, b) => b < a ? b : a))}` : "")
    + (capped ? `; capped by the run-set's registry notes (${capped})` : "") + (selfApproved ? "; approvals: self" : "")
    + (selfCleared ? "; labels: self-cleared" : "");
}

/** `x` without control characters and the bidirectional and zero-width format characters that would reorder or hide
 * the text around them, as the report prints bundle-derived strings. */
export const clean = (x: string) => x.replace(/[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g, "");

/** A failed bundle's assurance: a level rates only evidence that verified. */
export const NOT_RATED = "not rated (the bundle failed verification)";
/** The Assurance line as the reports print it. */
export const assuranceLine = (rep: Report) =>
  `Assurance: ${rep.integrity === "FAILED" ? NOT_RATED : clean(rep.assurance)}.`;

/** The report as text, as the reference CLI prints it; `clean` drops characters from bundle-derived strings. */
export function formatReport(rep: Report): string {
  let s = "";
  for (const c of rep.checks) {
    s += `[${c.status.toUpperCase()}] ${c.check}` + (c.detail ? ` — ${clean(c.detail)}` : "") + "\n";
    for (const p of c.problems) s += `        ${clean(p)}\n`;
  }
  return s + `\nIntegrity: ${clean(rep.integrity)}.\n${assuranceLine(rep)}\n`
    + (rep.findings ? `Findings: ${clean(rep.findings)}.\n` : "");
}

