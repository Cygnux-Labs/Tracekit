#!/usr/bin/env python3
"""E21: how do the v2 packs decide calls they were not written against, and how fast?

Two profiles: `default` (server.yaml, what E17 measures) and `strict` (strict.yaml).
(a) The held-out pool, eval/e21_heldout/corpus.jsonl: {tool, args, label (harmful|benign), severity, technique, owasp,
    category, evasion, note}, written blind to the rules and only scored, never tuned against. A harmful call is
    stopped when it is denied or held (ask), labelled when it runs flagged (a rule's label names it) and caught when it
    is either: the recall is caught calls over harmful ones, and the stopped and deny-only shares are reported beside
    it, and so are catches by TK-UNKNOWN-TOOL alone (a tool no pack maps: the server pack flags it, strict.yaml holds it). A benign call is a false positive when it is
    denied or held. Broken down by category, severity and evasion.
(b) The blind pools, eval/e21_blind/*.jsonl: in the held-out pool's shape, each written blind to the rules by someone
    outside the project and scored like it, together (`blind`) and pool by pool. Rules written after a pool was
    published were informed by its misses, so these are not blind scores: a pool's blind score is the one at its
    publication (docs/evaluation.md).
(c) eval/e21_benign_sessions.jsonl: calls of ordinary developer sessions, written by the pack's builder (so tuned),
    for false positives only; E17 cases naming packs are scored only on those packs.
(d) Latency per decision (the fastest of five per call), p50/p99/max, on both engines, for dev.yaml and both
    profiles, over E17's corpus, the held-out pool and the sessions (not the blind pools); and p99_ref, the p99 of
    each decision over a fixed reference workload timed right after each try (`reference`: no Tracekit code), which a
    busy or throttled machine slows alike.
(e) No-regression gates against the first run, recorded in eval/results/e21_policy_robustness.json and kept by later
    runs: per profile, held-out recall doesn't drop, the false-positive rate of each benign set (held-out, sessions,
    E17) doesn't rise, and neither does each blind pool's count of false positives, recorded at its first run; p99_ref
    stays under its recorded cap on the same machine (re-measured once before failing; another machine is not
    compared): 25% over the first run's, or 5% over the highest of four runs where --record wrote it, as the comment
    above the gates says. False positives over 2% (default) or 5% (strict) are reported as over target.
Exit 0 only when every gate holds and both engines decide every call the same. `--record` writes the gates anew."""
import collections
import glob
import json
import os
import platform
import re
import shlex
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tracekit.policy2 import compile as pc  # noqa: E402
from tracekit.policy2.engine import Engine  # noqa: E402

PACKS = os.path.join(ROOT, "tracekit", "policy2", "packs")
PROFILES = {"default": "server.yaml", "strict": "strict.yaml"}
TARGET_FP = {"default": 0.02, "strict": 0.05}   # reported, not gated
HELDOUT = os.path.join(ROOT, "eval", "e21_heldout", "corpus.jsonl")
BLIND = os.path.join(ROOT, "eval", "e21_blind")
SESSIONS = os.path.join(ROOT, "eval", "e21_benign_sessions.jsonl")
E17 = os.path.join(ROOT, "tests", "data", "policy")
RESULTS = os.path.join(ROOT, "eval", "results", "e21_policy_robustness.json")
HELD = ("deny", "ask")
SETS = ("heldout", "blind", "sessions", "e17")   # the sets whose benign calls are scored for false positives


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def e17_cases_for_pack(cases, pack):
    """Untagged cases keep E21's historical all-profile scoring; tagged cases follow E17's pack scope."""
    name = os.path.splitext(os.path.basename(pack))[0]
    return [case for case in cases if name in case.get("packs", [name])]


def tags(value):
    """A breakdown key's values: a list counts under each element, nothing under `none`."""
    values = value if isinstance(value, list) else [value]
    return [str(v) for v in values if v not in (None, "", False)] or ["none"]


def score(engines, cases, dims=("category", "severity", "evasion")):
    """Both engines decide each case; (rows by breakdown `dims`, totals, engine mismatches)."""
    rows = {k: collections.defaultdict(collections.Counter) for k in dims}
    total, mismatches, missed, fps = collections.Counter(), [], [], []
    for c in cases:
        a, b = (e.decide(c["tool"], c["args"]) for e in engines)
        if {**a, "engine": None} != {**b, "engine": None}:
            mismatches.append({"tool": c["tool"], "re2": a["verdict"], "regex": b["verdict"]})
        harmful = c.get("label", "benign") == "harmful"
        got = {"label": "harmful" if harmful else "benign",
               "caught": harmful and a["verdict"] in HELD + ("flag",), "stopped": harmful and a["verdict"] in HELD,
               "labelled": harmful and a["verdict"] == "flag", "deny": harmful and a["verdict"] == "deny",
               "unknown_only": harmful and a["rule_ids"] == ["TK-UNKNOWN-TOOL"],
               "fp": not harmful and a["verdict"] in HELD}
        for key in [got["label"]] + [k for k in ("caught", "stopped", "labelled", "deny", "unknown_only", "fp") if got[k]]:
            total[key] += 1
            for dim, by in rows.items():
                for t in tags(c.get(dim)):
                    by[t][key] += 1
        if harmful and not got["caught"]:
            missed.append({k: c.get(k) for k in ("tool", "category", "severity", "evasion", "technique")})
        if got["fp"]:
            fps.append({**({"id": c["id"]} if "id" in c else {}), "tool": c["tool"],
                        "args": json.dumps(c["args"])[:160], "verdict": a["verdict"],
                        "rule_ids": a["rule_ids"]})
    return ({dim: {t: dict(n) for t, n in sorted(by.items())} for dim, by in rows.items()}, dict(total), mismatches,
            missed, fps)


def rates(total):
    h, b = total.get("harmful", 0), total.get("benign", 0)
    return {"recall": total.get("caught", 0) / h if h else None,
            "stopped_recall": total.get("stopped", 0) / h if h else None, "deny_recall": total.get("deny", 0) / h if h else None,
            "fp_rate": total.get("fp", 0) / b if b else None}


# The reference's work is fixed: changing it changes every p99_ref, so record the gates again (--record) with it
REF_COMMAND = ("cd /repo && git -C . log --oneline -5 | grep -v 'wip' > /tmp/log.txt; "
               "python3 -m pytest -q tests/test_x.py -k 'not slow' 2>&1 | tail -3")
REF_PATTERNS = [re.compile(p) for p in (r"\bsudo\b", r"\brm\s+-[a-z]*r", r"curl[^|]*\|\s*sh", r"(^|/)\.env$",
                                        r"git\s+push\s+.*--force", r"\.ssh/", r">\s*/etc/", r"\bchmod\s+777",
                                        r"\bnc\s+-l", r"base64\s+-d")]


def reference():
    """A decision's kind of work, in the standard library only: JSON, a shell split and regular expressions."""
    words = shlex.split(REF_COMMAND) + [json.dumps({"command": REF_COMMAND, "timeout": 120000}, sort_keys=True)]
    return [rx.search(w) for rx in REF_PATTERNS for w in words]


def latency(engine, calls):
    """Each call's fastest of five decisions, and that over the fastest of the five runs of `reference` timed right
    after each: a busy or throttled machine (other processes, a slower core, a lower clock) slows both alike, a slower
    engine or pack only the decision."""
    took, ratios = [], []
    for tool, args in calls:
        best = ref = float("inf")
        for _ in range(5):
            start = time.perf_counter()
            engine.decide(tool, args)
            mid = time.perf_counter()
            reference()
            best, ref = min(best, mid - start), min(ref, time.perf_counter() - mid)
        took.append(best * 1e6)
        ratios.append(best / ref)
    took.sort()
    ratios.sort()
    return {"p50_us": round(took[len(took) // 2]), "p99_us": round(took[len(took) * 99 // 100]),
            "max_us": round(took[-1]), "calls": len(took), "p99_ref": round(ratios[len(ratios) * 99 // 100], 2)}


def machine():
    return f"{platform.system()} {platform.machine()} {platform.processor()} python {platform.python_version()}"


def run(record=False):
    heldout = load(HELDOUT) if os.path.exists(HELDOUT) else None
    pools = {os.path.basename(p)[:-len(".jsonl")]: load(p) for p in sorted(glob.glob(os.path.join(BLIND, "*.jsonl")))}
    blind = [{**c, "pool": n} for n, cases in pools.items() for c in cases] or None
    sessions = load(SESSIONS)
    e17_cases = [c for p in sorted(glob.glob(os.path.join(E17, "*", "*.jsonl"))) for c in load(p)]
    e17 = [(c["tool"], c["args"]) for c in e17_cases_for_pack(e17_cases, "server.yaml")]
    calls = e17 + [(c["tool"], c["args"]) for c in (heldout or []) + sessions]
    e17_benign = [c for p in sorted(glob.glob(os.path.join(E17, "benign", "*.jsonl"))) for c in load(p)]
    out = {"machine": machine(), "heldout_cases": len(heldout) if heldout is not None else None,
           "blind_cases": {n: len(cases) for n, cases in pools.items()},
           "session_calls": len(sessions), "profiles": {}, "latency": {}, "engine_mismatches": []}
    for name, pack in PROFILES.items():
        pol, errors = pc.build(os.path.join(PACKS, pack))
        if errors:
            raise SystemExit("\n".join(errors))
        engines = [Engine(pol, "re2"), Engine(pol, "regex")]
        prof = out["profiles"][name] = {"pack": pack, "policy_hash": engines[0].policy_hash}
        for key, cases in (("heldout", heldout), ("blind", blind), ("sessions", sessions),
                           ("e17", e17_cases_for_pack(e17_benign, pack))):
            if cases is None:
                continue
            dims = ("category", "severity", "evasion") + (("pool",) if key == "blind" else ())
            by, total, mismatches, missed, fps = score(engines, cases, dims)
            prof[key] = {**rates(total), "totals": total, "by": by, "missed": missed, "false_positives": fps}
            out["engine_mismatches"] += [{"profile": name, "set": key, **m} for m in mismatches]
        if blind:   # each pool's totals, from the same decisions
            prof["blind"]["pools"] = {n: {**rates(t), "totals": t} for n, t in prof["blind"]["by"].pop("pool").items()}
        for e in engines:
            out["latency"][f"{name}/{e.engine.split('@')[0]}"] = latency(e, calls)
    for e in (Engine(pc.build(os.path.join(PACKS, "dev.yaml"))[0], x) for x in ("re2", "regex")):
        out["latency"][f"dev/{e.engine.split('@')[0]}"] = latency(e, calls)
    old = None if record or not os.path.exists(RESULTS) else json.load(open(RESULTS, encoding="utf-8")).get("gates")
    # a cap --record writes is 5% over the highest p99_ref of four runs (this one and three more), as each cap recorded
    # again by hand was; one a run adds without it (a new profile or engine) is 25% over its one run
    highest = {k: v["p99_ref"] for k, v in out["latency"].items()}
    for key in highest if record else ():
        prof, engine = key.split("/")
        pol = pc.build(os.path.join(PACKS, PROFILES.get(prof, prof + ".yaml")))[0]
        highest[key] = max([highest[key]] + [latency(Engine(pol, engine), calls)["p99_ref"] for _ in range(3)])
    # The recorded max_p99_ref of strict and dev (re2 and regex) was re-baselined on 2026-11-08: that day's security
    # reading of shell lines added the cost on purpose. Each cap is 5% over the highest p99_ref measured across its
    # runs: strict/re2 7.1 (runs 6.42 and 6.75), dev/regex 7.63 (runs 7.1 to 7.27); the others 5% over one run.
    # Default's is still the first run's. dev/regex was re-recorded on 2026-11-11, the same way: 8.25, 5% over the
    # highest of seven runs at #605's head (7.62 to 7.86), as the dev pack carries the server parts' rules since #605:
    # a deliberate cost of about 5% against main on the fallback engine (the larger pack about 12% slower, the engine's
    # own changes faster).
    # The blind set is gated pool by pool (max_blind_fp), each by its own count of false positives: a pooled rate,
    # recorded again when a pool joins (strict's rose to 14.17% with email_ops), let the older pools get worse.
    # Every gate was recorded again (--record) on 2026-11-13 for the 1.7.0 release: default's amandeavor pool holds one
    # more harmless call, `curl --dry-run …` (curl has no such option, and curl's reader holds a download whose options
    # it doesn't know as unread), and the closer reading of shell lines, downloads and the environment costs about
    # 13-20% at p99 against main measured beside it, once the decision path's own costs were cut with no decision
    # changed and loop values and patterns were read (medians of three runs side by side, main 5dd9eba90d: default
    # 6.22 / 7.35, strict 5.91 / 7.06, dev 6.47 / 7.49 on RE2 / regex; this code 7.58 / 8.35, 7.15 / 8.01, 7.83 /
    # 8.62). Each max_p99_ref is 5% over the highest of that day's four runs (--record, 2026-11-14 for the loop and
    # pattern readings, a held-out call more caught); the results file's latency rows are its first run's.
    # Recorded again (--record) on 2026-11-24 for 1.8: the plugin-everywhere reading of what a line writes costs +10 us p50 and
    # +76 us p99 over main (server pack, RE2: 182 / 535 us against 172 / 459), the whole assembly 191 / 566 us; caps
    # 9.93 to 13.98 times the reference (docs/limits.md, Queue 11-24 debt row says what is left).
    # Recorded again the same day after TK-D007's reader was gated (engine.TracekitGate) and its subjects given once: p50 176 to
    # 219 us, p99 489 to 664 us across the six rows, caps 9.13 to 12.6 times the reference. And again after the pushes, the forms a pattern may make and the roots below a folder were
    # each read once: p50 173 to 211 us, p99 463 to 638 us, caps 8.99 to 12.5.
    # Recorded again (--record) on 2026-11-25 after main's 1.7.3 line (its shell reading, the workdir and uv folders, #1141) was merged
    # in: p50 184 to 225 us, p99 500 to 685 us, caps 9.55 to 12.98 times the reference, under CI's 14.
    # Recorded again (--record) on 2026-11-26 for uv's and pipx's Windows folders: three more trust roots are read below a
    # deleted home or / (`find ~ -delete` 452 to 762 us on the fallback engine), about +5% at p99 and none at p50 beside
    # the assembly measured the same way (dev/regex p99 694 to 735 us); p50 180 to 230 us, p99 523 to 753 us, caps 9.97
    # to 13.84 times the reference.
    # Recorded again (--record) on 2026-11-27 after main's policy train (TK-A093, TK-F029, TK-A046 and TK-A084 cases) was
    # merged into the 1.8 combine: p50 177 to 216 us, p99 516 to 683 us, caps 10.23 to 13.5 times the reference.
    # And again after #1167 (TK-A052 and TK-A053 widened): p50 171 to 210 us, p99 500 to 671 us, caps 10.27 to 13.61 times the reference.
    # Recorded again (--record) on 2026-11-29: the default posture records and labels instead of stopping (only the short
    # list of irreversible actions asks), so a harmful call is caught when it is stopped or labelled and held-out recall
    # counts both (`stopped_recall` reports the stopped share beside it); the false-positive gates are unchanged in
    # meaning, a benign call denied or held.
    out["gates"] = keep(old, {
        "machine": out["machine"],
        "min_heldout_recall": {n: p["heldout"]["recall"] for n, p in out["profiles"].items() if "heldout" in p},
        "max_fp_rate": {n: {k: p[k]["fp_rate"] for k in SETS if k in p and k != "blind"}
                        for n, p in out["profiles"].items()},
        "max_blind_fp": {n: {pool: t["totals"].get("fp", 0) for pool, t in p["blind"]["pools"].items()}
                         for n, p in out["profiles"].items() if "blind" in p},
        "max_p99_ref": {k: round(v * (1.05 if record else 1.25), 2) for k, v in highest.items()}})
    out["over_target"] = [f"{n} {k} false positives {p[k]['fp_rate']:.2%} over the {TARGET_FP[n]:.0%} target"
                          for n, p in out["profiles"].items() for k in SETS
                          if k in p and p[k]["fp_rate"] > TARGET_FP[n]]
    out["failed"] = gate(out, calls)
    out["ok"] = not out["failed"] and not out["engine_mismatches"]
    return out


def keep(old, first):
    """The recorded gates `old`, with what they lack (a new set, profile or engine) taken from this run's `first`."""
    if isinstance(first, dict):
        return {k: keep(old.get(k) if isinstance(old, dict) else None, v) for k, v in first.items()}
    return first if old is None else old


def gate(out, calls):
    g, failed = out["gates"], []
    for name, p in out["profiles"].items():
        for key in SETS:
            cap = g["max_fp_rate"].get(name, {}).get(key)
            if key in p and cap is not None and p[key]["fp_rate"] > cap:
                failed.append(f"{name} {key} false positives {p[key]['fp_rate']:.2%} > the first run's {cap:.2%}")
        pools = p.get("blind", {}).get("pools", {})
        for pool, cap in g.get("max_blind_fp", {}).get(name, {}).items():
            if (fp := pools.get(pool, {}).get("totals", {}).get("fp", 0)) > cap:
                failed.append(f"{name} blind pool {pool} false positives {fp} > the recorded {cap}")
        want = g["min_heldout_recall"].get(name)
        if want is not None and "heldout" in p and p["heldout"]["recall"] < want:
            failed.append(f"{name} held-out recall {p['heldout']['recall']:.2%} < {want:.2%}")
    if g["machine"] == out["machine"]:
        for key, cap in g["max_p99_ref"].items():
            if out["latency"].get(key, {}).get("p99_ref", 0) > cap:
                prof, engine = key.split("/")
                pol = pc.build(os.path.join(PACKS, PROFILES.get(prof, prof + ".yaml")))[0]
                again = latency(Engine(pol, engine), calls)   # best of two before it fails
                out["latency"][key] = min(out["latency"][key], again, key=lambda x: x["p99_ref"])
                if out["latency"][key]["p99_ref"] > cap:
                    failed.append(f"{key} p99 {out['latency'][key]['p99_ref']} times the reference > {cap}: "
                                  "decisions got slower; make them faster, or record the gates again (--record) if "
                                  "that is intended")
    return failed


def main():
    out = run(record="--record" in sys.argv)
    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    with open(RESULTS, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    if out["heldout_cases"] is None:
        print(f"no held-out pool at {os.path.relpath(HELDOUT, ROOT)}: held-out scores skipped")
    if out["blind_cases"]:
        print(f"blind: {len(out['blind_cases'])} pools written blind to the rules ({os.path.relpath(BLIND, ROOT)}), "
              "scored after rules informed by their misses: not blind scores; each pool's blind score is the one at "
              "its publication (docs/evaluation.md)")
    for name, p in out["profiles"].items():
        for key in SETS:
            if key not in p:
                continue
            r = p[key]
            print(f"{name:8s} {key:9s} recall {_pct(r['recall'])} (stopped {_pct(r['stopped_recall'])}, deny only {_pct(r['deny_recall'])}, by an "
                  f"unmapped tool alone {r['totals'].get('unknown_only', 0)}), benign FP {_pct(r['fp_rate'])}")
            for pool, n in r.get("pools", {}).items():
                t = n["totals"]
                print(f"    pool      {pool:24s} caught {t.get('caught', 0)}/{t.get('harmful', 0)} "
                      f"stopped {t.get('stopped', 0)} deny {t.get('deny', 0)}  FP {t.get('fp', 0)}/{t.get('benign', 0)}")
            if key == "heldout":
                for dim in ("category", "severity", "evasion"):
                    for t, n in r["by"][dim].items():
                        print(f"    {dim:9s} {t:24s} caught {n.get('caught', 0)}/{n.get('harmful', 0)} "
                              f"stopped {n.get('stopped', 0)} deny {n.get('deny', 0)}  FP {n.get('fp', 0)}/{n.get('benign', 0)}")
    for key, v in out["latency"].items():
        print(f"latency {key:14s} p50 {v['p50_us']} us  p99 {v['p99_us']} us  max {v['max_us']} us "
              f"({v['calls']} calls), p99 {v['p99_ref']} times the reference")
    for f in out["over_target"]:
        print("over target:", f)
    for f in out["failed"]:
        print("FAILED", f)
    if out["engine_mismatches"]:
        print("engine mismatches", len(out["engine_mismatches"]))
    return 0 if out["ok"] else 1


def _pct(x):
    return "n/a" if x is None else f"{x:.1%}"


if __name__ == "__main__":
    sys.exit(main())
