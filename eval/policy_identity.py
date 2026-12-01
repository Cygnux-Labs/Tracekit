#!/usr/bin/env python3
"""Decide a fixed corpus on every shipped pack and both engines (only the fallback where this Python has no RE2: compare
runs made on one machine), and write the decisions as JSON.

For anyone changing the policy engine, compiler or packs: a change meant to leave decisions as they were (a speed-up,
a refactor) must leave these bytes as they were.

    git worktree add ../main-tree origin/main
    (cd ../main-tree && python eval/policy_identity.py /tmp/before.json)
    python eval/policy_identity.py /tmp/after.json
    cmp /tmp/before.json /tmp/after.json

The corpus is E17's cases, the held-out and blind pools, the sessions, E17's ordinary commands and both lines of each
hostile twin (tests/test_hostile_twins.py). The output is sorted and holds no timing, path or engine name, so equal
decisions are equal bytes. Each run takes the tree it sits in."""
import argparse
import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("", "eval", "tests"):
    sys.path.insert(0, os.path.join(ROOT, sub))
import e21_policy_robustness as e  # noqa: E402
import test_hostile_twins as th  # noqa: E402
from tracekit.policy2 import compile as pc  # noqa: E402
from tracekit.policy2.engine import Engine  # noqa: E402


def corpus():
    calls = {}

    def add(tool, args):
        calls[json.dumps([tool, args], sort_keys=True)] = (tool, args)

    for path in (sorted(glob.glob(os.path.join(e.E17, "*", "*.jsonl"))) + [e.HELDOUT, e.SESSIONS]
                 + sorted(glob.glob(os.path.join(e.BLIND, "*.jsonl")))):
        for c in e.load(path):
            add(c["tool"], c["args"])
    with open(os.path.join(e.E17, "ordinary_commands.txt"), encoding="utf-8") as f:
        for line in f:
            if line.strip():
                add("Bash", {"command": line.rstrip("\n")})
    for rid in sorted(set(th.LINES) | set(th.CALLS)):
        for _shape, base, twin in th.twins(rid):
            add(*base)
            add(*twin)
    return calls


def decisions(sample=None):
    """`sample`: about that many calls, every k-th of the corpus (the tool's test uses it; people run the whole)."""
    calls = corpus()
    if sample:
        calls = dict(list(calls.items())[::max(1, len(calls) // sample)])
    out = {}
    for name in sorted(os.listdir(e.PACKS)):
        pol = pc.build(os.path.join(e.PACKS, name))[0]
        for backend in th.BACKENDS:
            eng = Engine(pol, backend)
            out[f"{name}/{backend}"] = [{k: v for k, v in eng.decide(t, a).items() if k != "engine"}
                                        for t, a in calls.values()]
    return {"calls": list(calls), "decisions": out}


def main(path, sample=None):
    result = decisions(sample)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, sort_keys=True)
    print(f"calls {len(result['calls'])}, packs x engines {len(result['decisions'])}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out")
    ap.add_argument("--sample", type=int, help="decide about this many calls (every k-th), not the whole corpus")
    args = ap.parse_args()
    main(args.out, args.sample)
