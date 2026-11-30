#!/usr/bin/env python3
"""E21, relative: is this tree's policy decision slower than main's, measured on the same machine in the same job?

usage: e21_relative.py BASE_TREE [--rounds 3] [--threshold 1.05]

BASE_TREE is a checkout of the code to compare against (CI: `git worktree add` of origin/main). The candidate is this
checkout. For dev, server and strict on both engines (re2 and regex), each tree decides E21's latency calls (E17's
server cases, the held-out pool and the sessions) in its own subprocess with PYTHONPATH set to the tree, so the two
packages never share a process. Rounds interleave (base, candidate, base, candidate, ...); each call's time is its
fastest of five decisions in a round, then its fastest over the rounds. The p99 of those times is compared:
candidate / base. Exit 1 when any pack/engine is over `--threshold` (default 1.05, see docs/evaluation.md for the
spread this was set against); a table prints either way. A busy or throttled machine slows both trees alike.

E21_RELATIVE_SLOW_US=n makes the candidate's every decision n microseconds slower: how the gate is shown to fail."""
import argparse
import glob
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKS = (("dev", "dev.yaml"), ("server", "server.yaml"), ("strict", "strict.yaml"))
ENGINES = ("re2", "regex")
TRIES = 5


def calls():
    sys.path.insert(0, HERE)
    import e21_policy_robustness as e
    out = [(c["tool"], c["args"]) for p in sorted(glob.glob(os.path.join(e.E17, "*", "*.jsonl")))
           for c in e.load(p) if "server" in c.get("packs", ["server"])]
    return out + [(c["tool"], c["args"]) for c in e.load(e.HELDOUT) + e.load(e.SESSIONS)]


def worker(tree, calls_path):
    """Print {pack/engine: [each call's fastest of TRIES decisions in microseconds]} for the tree on PYTHONPATH."""
    from tracekit.policy2 import compile as pc
    from tracekit.policy2.engine import Engine
    import tracekit
    if not os.path.realpath(tracekit.__file__).startswith(os.path.realpath(tree) + os.sep):
        raise SystemExit(f"{tracekit.__file__} is not in {tree}")
    slow = float(os.environ.get("E21_RELATIVE_SLOW_US", "0")) / 1e6
    with open(calls_path, encoding="utf-8") as f:
        cs = json.load(f)
    out = {}
    for name, pack in PACKS:
        pol, errors = pc.build(os.path.join(tree, "tracekit", "policy2", "packs", pack))
        if errors:
            raise SystemExit("\n".join(errors))
        for backend in ENGINES:
            eng = Engine(pol, backend)
            times = []
            for tool, args in cs:
                best = float("inf")
                for _ in range(TRIES):
                    start = time.perf_counter()
                    eng.decide(tool, args)
                    if slow:
                        done = time.perf_counter()
                        while time.perf_counter() - done < slow:
                            pass
                    best = min(best, time.perf_counter() - start)
                times.append(best * 1e6)
            out[f"{name}/{backend}"] = times
    json.dump(out, sys.stdout)


def p99(xs):
    xs = sorted(xs)
    return xs[len(xs) * 99 // 100]


def measure(tree, calls_path, slow):
    env = {**os.environ, "PYTHONPATH": tree}
    if slow:
        env["E21_RELATIVE_SLOW_US"] = slow
    else:
        env.pop("E21_RELATIVE_SLOW_US", None)
    done = subprocess.run([sys.executable, os.path.abspath(__file__), "--worker", tree, calls_path], env=env,
                          capture_output=True, text=True, cwd=tree)
    if done.returncode:
        raise SystemExit(f"worker for {tree} failed:\n{done.stderr}")
    return json.loads(done.stdout)


def compare(base_tree, rounds, threshold, calls_path, slow=""):
    best = {"base": {}, "candidate": {}}
    for _ in range(rounds):
        for who, tree, s in (("base", base_tree, ""), ("candidate", ROOT, slow)):
            for key, times in measure(tree, calls_path, s).items():
                old = best[who].get(key)
                best[who][key] = times if old is None else [min(a, b) for a, b in zip(old, times)]
    rows = {}
    for key in best["base"]:
        b, c = p99(best["base"][key]), p99(best["candidate"][key])
        rows[key] = {"base_p99_us": round(b, 1), "candidate_p99_us": round(c, 1), "ratio": round(c / b, 3),
                     "over": c / b > threshold}
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base", nargs="?")
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--threshold", type=float, default=1.05)
    ap.add_argument("--worker", nargs=2, metavar=("TREE", "CALLS"))
    args = ap.parse_args()
    if args.worker:
        return worker(*args.worker)
    if not args.base:
        ap.error("BASE_TREE is required")
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        calls_path = os.path.join(tmp, "calls.json")
        with open(calls_path, "w", encoding="utf-8") as f:
            json.dump(calls(), f)
        rows = compare(os.path.abspath(args.base), args.rounds, args.threshold, calls_path,
                       os.environ.get("E21_RELATIVE_SLOW_US", ""))
    print(f"{'pack/engine':14} {'base p99 us':>12} {'this p99 us':>12} {'ratio':>7}")
    for key, r in rows.items():
        print(f"{key:14} {r['base_p99_us']:>12} {r['candidate_p99_us']:>12} {r['ratio']:>7}{'  OVER' if r['over'] else ''}")
    over = [k for k, r in rows.items() if r["over"]]
    print(f"threshold {args.threshold}: " + (f"FAIL, over for {', '.join(over)}" if over else "ok"))
    return 1 if over else 0


if __name__ == "__main__":
    sys.exit(main())
