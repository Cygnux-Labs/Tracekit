#!/usr/bin/env python3
"""E21, relative: is this tree's policy decision slower than main's, measured on the same machine in the same job?

usage: e21_relative.py BASE_TREE [--rounds 3] [--threshold 1.05] [--out FILE] [--ignore-event]

BASE_TREE is a checkout of the code to compare against (CI: `git worktree add` of origin/main). The candidate is this
checkout. For dev, server and strict on both engines (re2 where this Python has it, and regex), each tree decides
E21's latency calls (E17's server cases, the held-out pool and the sessions) in its own subprocess with PYTHONPATH set
to the tree, so the two packages never share a process. A round is one subprocess per tree, and the tree that goes first alternates round by
round (base, candidate, candidate, base, ...). In a subprocess the calls are decided in five whole passes, so no call
is decided twice in a row; a call's time is its fastest pass, then its fastest round. The p50 and p99 of those times
are compared: candidate / base. A pack/engine is over when it is past `--threshold` (default 1.05) at either. When
any is over, the whole measurement is made once more (as E21's own gate re-measures once before failing), and the
exit is 1 only when a pack/engine is over both times; the tables print either way. A busy or throttled machine slows
both trees alike.

The base follows the GitHub event (GITHUB_EVENT_NAME), unless --ignore-event: `merge_group` compares with the queue's
base commit (merge_group.base_sha in GITHUB_EVENT_PATH) instead of BASE_TREE; `push` and `schedule` run on main itself,
so main against main is skipped (exit 0); anything else, a pull request, uses BASE_TREE.

E21_RELATIVE_SLOW_PCT=n makes each of the candidate's decisions n percent slower than its own time: how the gate is
shown to fail."""
import argparse
import glob
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKS = (("dev", "dev.yaml"), ("server", "server.yaml"), ("strict", "strict.yaml"))
ENGINES = ("re2", "regex") if importlib.util.find_spec("re2") else ("regex",)
PASSES = 5


def calls():
    sys.path.insert(0, HERE)
    import e21_policy_robustness as e
    out = [(c["tool"], c["args"]) for p in sorted(glob.glob(os.path.join(e.E17, "*", "*.jsonl")))
           for c in e.load(p) if "server" in c.get("packs", ["server"])]
    return out + [(c["tool"], c["args"]) for c in e.load(e.HELDOUT) + e.load(e.SESSIONS)]


def worker(tree, calls_path):
    """Print {pack/engine: [each call's fastest of PASSES whole-pass decisions in microseconds]} for the tree."""
    from tracekit.policy2 import compile as pc
    from tracekit.policy2.engine import Engine
    import tracekit
    if not os.path.realpath(tracekit.__file__).startswith(os.path.realpath(tree) + os.sep):
        raise SystemExit(f"{tracekit.__file__} is not in {tree}")
    slow = float(os.environ.get("E21_RELATIVE_SLOW_PCT", "0")) / 100
    with open(calls_path, encoding="utf-8") as f:
        cs = json.load(f)
    out = {}
    for name, pack in PACKS:
        pol, errors = pc.build(os.path.join(tree, "tracekit", "policy2", "packs", pack))
        if errors:
            raise SystemExit("\n".join(errors))
        for backend in ENGINES:
            eng = Engine(pol, backend)
            best = [float("inf")] * len(cs)
            for _ in range(PASSES):
                for i, (tool, args) in enumerate(cs):
                    start = time.perf_counter()
                    eng.decide(tool, args)
                    done = time.perf_counter()
                    while time.perf_counter() - done < (done - start) * slow:
                        pass
                    best[i] = min(best[i], time.perf_counter() - start)
            out[f"{name}/{backend}"] = [t * 1e6 for t in best]
    json.dump(out, sys.stdout)


def quantile(xs, per_cent):
    xs = sorted(xs)
    return xs[len(xs) * per_cent // 100]


def measure(tree, calls_path, slow):
    env = {**os.environ, "PYTHONPATH": tree}
    env.pop("E21_RELATIVE_SLOW_PCT", None)
    if slow:
        env["E21_RELATIVE_SLOW_PCT"] = slow
    done = subprocess.run([sys.executable, os.path.abspath(__file__), "--worker", tree, calls_path], env=env,
                          capture_output=True, text=True, cwd=tree)
    if done.returncode:
        raise SystemExit(f"worker for {tree} failed:\n{done.stderr}")
    return json.loads(done.stdout)


def compare(base_tree, rounds, threshold, calls_path, slow=""):
    best = {"base": {}, "candidate": {}}
    for n in range(rounds):
        order = (("base", base_tree, ""), ("candidate", ROOT, slow))
        for who, tree, s in order if n % 2 == 0 else order[::-1]:
            for key, times in measure(tree, calls_path, s).items():
                old = best[who].get(key)
                best[who][key] = times if old is None else [min(a, b) for a, b in zip(old, times)]
    rows = {}
    for key in best["base"]:
        row = {}
        for q in (50, 99):
            b, c = quantile(best["base"][key], q), quantile(best["candidate"][key], q)
            row.update({f"base_p{q}_us": round(b, 1), f"candidate_p{q}_us": round(c, 1), f"ratio_p{q}": round(c / b, 3)})
        row["over"] = max(row["ratio_p50"], row["ratio_p99"]) > threshold
        rows[key] = row
    return rows


def show(rows, threshold):
    print(f"{'pack/engine':14} {'base p50':>9} {'this p50':>9} {'ratio':>6} {'base p99':>9} {'this p99':>9} {'ratio':>6}  (us)")
    for key, r in rows.items():
        print(f"{key:14} {r['base_p50_us']:>9} {r['candidate_p50_us']:>9} {r['ratio_p50']:>6} "
              f"{r['base_p99_us']:>9} {r['candidate_p99_us']:>9} {r['ratio_p99']:>6}{'  OVER' if r['over'] else ''}")
    print(f"threshold {threshold}")


def gate(measure_once, threshold):
    """(the rows of the last measurement, the rows over in it). A noisy runner can push a row over once, as E21's own
    gate allows, so a measurement with a row over is made again and only a row over both times fails."""
    rows = measure_once()
    show(rows, threshold)
    if not any(r["over"] for r in rows.values()):
        print("ok")
        return rows, []
    print("re-measured once")
    again = measure_once()
    show(again, threshold)
    over = [k for k, r in again.items() if r["over"] and rows[k]["over"]]
    print(f"FAIL, over both times for {', '.join(over)}" if over else "ok")
    return again, over


def plan(env):
    """What the GitHub event says to compare: ("skip", why), ("sha", the merge queue's base commit) or ("given", None)."""
    event = env.get("GITHUB_EVENT_NAME", "")
    if event in ("push", "schedule"):
        return "skip", f"a {event} runs on main itself, so main against main would compare the code with itself"
    if event == "merge_group":
        with open(env["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
            return "sha", json.load(f)["merge_group"]["base_sha"]
    return "given", None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base", nargs="?")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--threshold", type=float, default=1.05)
    ap.add_argument("--out", help="also write the rows here as JSON")
    ap.add_argument("--ignore-event", action="store_true", help="compare with BASE_TREE whatever the GitHub event is")
    ap.add_argument("--worker", nargs=2, metavar=("TREE", "CALLS"))
    args = ap.parse_args()
    if args.worker:
        return worker(*args.worker)
    if not args.base:
        ap.error("BASE_TREE is required")
    what, value = ("given", None) if args.ignore_event else plan(os.environ)
    if what == "skip":
        print(f"skipped: {value}")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        base = os.path.abspath(args.base)
        if what == "sha":
            base = os.path.join(tmp, "base")
            subprocess.run(["git", "fetch", "--no-tags", "--depth=1", "origin", value], cwd=ROOT, check=True)
            subprocess.run(["git", "worktree", "add", "--detach", base, value], cwd=ROOT, check=True)
        try:
            calls_path = os.path.join(tmp, "calls.json")
            with open(calls_path, "w", encoding="utf-8") as f:
                json.dump(calls(), f)
            slow = os.environ.get("E21_RELATIVE_SLOW_PCT", "")
            rows, over = gate(lambda: compare(base, args.rounds, args.threshold, calls_path, slow), args.threshold)
        finally:
            if what == "sha":
                subprocess.run(["git", "worktree", "remove", "--force", base], cwd=ROOT)
                shutil.rmtree(base, ignore_errors=True)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=1, sort_keys=True)
    return 1 if over else 0


if __name__ == "__main__":
    sys.exit(main())
