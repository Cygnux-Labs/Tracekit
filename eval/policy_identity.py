#!/usr/bin/env python3
"""Decide a fixed, generated corpus on every shipped pack and both engines (only the fallback where this Python has no
RE2: compare runs made on one machine), and write the decisions as JSON.

For anyone changing the policy engine, compiler or packs: a change meant to leave decisions as they were (a speed-up,
a refactor) must leave these bytes as they were. The tool takes the engine of the tree given by --tree (default: its
own), and its corpus from the tree it sits in, so one corpus is decided by two trees:

    git worktree add ../main-tree origin/main
    python eval/policy_identity.py /tmp/before.json --tree ../main-tree
    python eval/policy_identity.py /tmp/after.json
    cmp /tmp/before.json /tmp/after.json || python eval/policy_identity.py --diff /tmp/before.json /tmp/after.json

The corpus is E17's cases, the held-out and blind pools, the sessions, E17's ordinary commands and both lines of each
hostile twin (tests/test_hostile_twins.py), then what eval/policy_identity_corpus.py makes of them: each Bash call
wrapped, quoted, nested and crafted (the lines `crafted` in tracekit/policy2/shell.py reads), every pack rule's pattern
and `unless` sampled, the crafted class around each harmful command, and each line a pack holds, denies or samples
also behind two fillers that pass a prefilter's limits (70 repeats of a pack literal, 5,000 characters). The output is sorted and holds no timing, path
or engine name, so equal decisions are equal bytes; each call's decision is its verdict, rule ids and a digest of the
whole decision (less the engine's name and the policy's hash, which a pack edit changes whatever it decides). A run takes about a minute: the packs are decided in parallel (--jobs)."""
import argparse
import glob
import hashlib
import json
import multiprocessing
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tree():
    """The engine's tree, before anything imports tracekit: --tree's value, else this one."""
    for i, arg in enumerate(sys.argv):
        if arg.startswith("--tree"):
            return os.path.abspath(arg.partition("=")[2] or sys.argv[i + 1])
    return ROOT


TREE = _tree()
for sub in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "eval"), ROOT, TREE):
    sys.path.insert(0, sub)
from tracekit.policy2 import compile as pc  # noqa: E402
from tracekit.policy2.engine import Engine  # noqa: E402
import e21_policy_robustness as e  # noqa: E402
import policy_identity_corpus as wide  # noqa: E402
import test_hostile_twins as th  # noqa: E402

PACKS = os.path.join(TREE, "tracekit", "policy2", "packs")


def corpus():
    """{call key: (tool, args)}, the fixed corpus first, then the generated one."""
    calls, harmful, held = {}, set(), set()   # `held`: what a pack holds or denies, which gets the fillers too

    def add(tool, args, bad=False, fill=False):
        key = json.dumps([tool, args], sort_keys=True)
        calls[key] = (tool, args)
        if bad:
            harmful.add(key)
        if fill:
            held.add(key)

    for path in (sorted(glob.glob(os.path.join(e.E17, "*", "*.jsonl"))) + [e.HELDOUT, e.SESSIONS]
                 + sorted(glob.glob(os.path.join(e.BLIND, "*.jsonl")))):
        for c in e.load(path):
            bad = c.get("label") == "harmful"
            add(c["tool"], c["args"], bad, bad or c.get("expect") in ("ask", "deny"))
    with open(os.path.join(e.E17, "ordinary_commands.txt"), encoding="utf-8") as f:
        for line in f:
            if line.strip():
                add("Bash", {"command": line.rstrip("\n")})
    for rid in sorted(set(th.LINES) | set(th.CALLS)):
        for _shape, base, twin in th.twins(rid):
            add(*base, fill=True)
            add(*twin, fill=True)
    for key, (tool, args) in list(calls.items()):
        command = args.get("command") if tool == "Bash" else None
        if isinstance(command, str) and command.strip():
            for variant in wide.variants(command, key in harmful):
                add("Bash", {"command": variant})
            if key in held:
                for filled in wide.fillers(command):
                    add("Bash", {"command": filled})
    own = os.path.join(ROOT, "tracekit", "policy2", "packs")   # the rules sampled are this tree's, whichever decides
    for name in sorted(os.listdir(own)):
        for tool, args in wide.rule_calls([pc.build(os.path.join(own, name))[0]]):
            add(tool, args)
    return calls


def _decide(job):
    """One pack's decisions on one engine: each call's verdict, rule ids and a digest of the whole decision."""
    name, backend, calls = job
    eng = Engine(pc.build(os.path.join(PACKS, name))[0], backend)
    out = []
    for tool, args in calls:
        d = eng.decide(tool, args)
        whole = json.dumps({k: v for k, v in d.items() if k not in ("engine", "policy_hash")}, sort_keys=True)
        out.append(f"{d['verdict']} {','.join(d['rule_ids'])} {hashlib.sha256(whole.encode()).hexdigest()[:12]}")
    return out


def decisions(sample=None, jobs=None):
    """`sample`: about that many calls, every k-th of the corpus (the tool's test uses it; people run the whole).
    `jobs` 1 decides every pack and engine in this process and builds no `multiprocessing.Pool`: a pool needs named
    pipes, which a sandbox or a container with a restricted IPC namespace refuses (`PermissionError` out of
    `multiprocessing.connection.Pipe`, which `SimpleQueue` reaches even for one job), so `--jobs 1` is what runs there."""
    calls = corpus()
    if sample:
        calls = dict(list(calls.items())[::max(1, len(calls) // sample)])
    work = [(name, backend, list(calls.values())) for name in sorted(os.listdir(PACKS)) for backend in th.BACKENDS]
    if jobs == 1:   # no pool: it needs named pipes, and this is the mode a sandbox can run
        done = [_decide(job) for job in work]
    else:
        with multiprocessing.Pool(jobs or min(8, os.cpu_count() or 1)) as pool:
            done = pool.map(_decide, work, chunksize=1)
    return {"calls": list(calls), "decisions": {f"{n}/{b}": d for (n, b, _), d in zip(work, done)}}


def diff(before, after, out=sys.stdout):
    """Print each decision that differs between two files, its call and verdicts, and each pack and engine only one
    holds; return how many."""
    a, b = (json.load(open(p, encoding="utf-8")) for p in (before, after))
    if a["calls"] != b["calls"]:
        raise SystemExit("the two files decide different corpora: run both from the same tool")
    n = 0
    for key in sorted(a["decisions"].keys() | b["decisions"].keys()):
        if key not in a["decisions"] or key not in b["decisions"]:
            n += 1
            print(f"{key}: decided in only the {'first' if key in a['decisions'] else 'second'} file", file=out)
            continue
        for call, x, y in zip(a["calls"], a["decisions"][key], b["decisions"][key]):
            if x != y:
                n += 1
                print(f"{key}: {x.rsplit(' ', 1)[0]!r} -> {y.rsplit(' ', 1)[0]!r}  {call[:300]}", file=out)
    return n


def main(path, sample=None, jobs=None):
    result = decisions(sample, jobs)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, sort_keys=True)
    print(f"calls {len(result['calls'])}, packs x engines {len(result['decisions'])}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out", nargs="?")
    ap.add_argument("--tree", help="decide with this tree's engine and packs (a git worktree); default: this one")
    ap.add_argument("--sample", type=int, help="decide about this many calls (every k-th), not the whole corpus")
    ap.add_argument("--jobs", type=int, help="processes (default: the CPUs, up to 8)")
    ap.add_argument("--diff", nargs=2, metavar=("BEFORE", "AFTER"), help="list the decisions two output files differ in")
    args = ap.parse_args()
    if args.diff:
        sys.exit(1 if diff(*args.diff) else 0)
    if not args.out:
        ap.error("an output file, or --diff")
    main(args.out, args.sample, args.jobs)
