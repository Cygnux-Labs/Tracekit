#!/usr/bin/env python3
"""Replay Claude Code transcripts through a policy's `from: untrusted` rules, with a provenance index built as the
signer builds one, and list the calls those rules would hold.

`tracekit audit` decides each call with no index, so it can't say what TK-P001..TK-P003 would do. This script keeps
one index per transcript: the typed part of each prompt is trusted, the harness's wrapped parts and the results of
the policy's `untrusted` tools are untrusted, trusted wins (SignerService._index), and a result too large to send
whole leaves the index partial, as a digest does (every `from: untrusted` rule then matches).

    python scripts/provenance_replay.py                       # ~/.claude/projects, the dev pack
    python scripts/provenance_replay.py DIR --policy FILE      # another transcripts folder or policy

Read-only and local. lean: the transcript is what Claude Code wrote, not what the hook sent: wrappers Claude Code adds
after the hooks run read as untrusted here, and a subagent's transcript is its own run.
"""
import argparse
import collections
import glob
import json
import os
import sys

from tracekit import provenance
from tracekit.integrations.claude_code import prompt_parts
from tracekit.policy2.compile import SECTIONS
from tracekit.sdk.client import sendable
from tracekit.signer.service import DEFAULT_POLICY, PROVENANCE_MAX, evaluate, load_policy


def replay(path, engine, rules):
    """[(call name, rule id, the untrusted entry's tool or the index state)] for the transcript at `path`."""
    idx, state, tools, held = {}, "complete", {}, []

    def index(value, trust, source):
        nonlocal state
        pairs, overflow = provenance.values(value)
        if overflow:
            state = "truncated"
        for kind, v in pairs:
            had = idx.get((kind, v))
            if had is None and len(idx) >= PROVENANCE_MAX:
                state = "truncated"
            elif had is None or (trust == "trusted" and had["trust"] == "untrusted"):
                idx[kind, v] = {"trust": trust, "tool": source}

    def untrusted(subject, field=None):   # SignerService._provenance's lookups, on (kind, value) keys
        if field == "link":
            s = idx.get(("url", subject)) if state == "complete" and provenance.norm(subject) == subject else None
            return [("url", s)] if s and s["trust"] == "untrusted" else []
        if state != "complete":
            return [state]
        if field == "sends_to":
            s = idx.get(("host", provenance.host(subject)))
            return [("host", s)] if s and s["trust"] == "untrusted" else []
        pairs, overflow = provenance.values(subject, False)
        found = [(k, s) for k, v in pairs if (s := idx.get((k, v))) and s["trust"] == "untrusted"]
        return found or (["overflow"] if overflow else [])

    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                e = json.loads(line)
            except ValueError:
                continue
            content = (e.get("message") or {}).get("content")
            if e.get("type") == "user" and isinstance(content, str) and not e.get("isMeta"):
                typed, wrapped = prompt_parts(content, "claude-code")
                index(typed, "trusted", "prompt")
                for source, value, _ in wrapped:
                    index(value, "untrusted", source)
            for b in content if isinstance(content, list) else ():
                if not isinstance(b, dict):
                    continue
                if b.get("type") == "tool_result":
                    name = tools.get(b.get("tool_use_id"))
                    if name and engine.untrusted_results(name):
                        if sendable(b.get("content")):
                            index(b.get("content"), "untrusted", name)
                        elif state == "complete":
                            state = "partial"
                elif b.get("type") == "tool_use" and e.get("type") == "assistant":
                    tools[b.get("id")] = b.get("name")
                    d = evaluate(engine, b.get("name"), b.get("input") or {}, untrusted=untrusted)[0]
                    for rule in rules.intersection(d.get("rule_ids", ())):
                        hits = untrusted(json.dumps(b.get("input"))) if state == "complete" else [state]
                        held.append((b.get("name"), rule, next((h[1]["tool"] for h in hits if isinstance(h, tuple)),
                                                               hits[0] if hits else "?")))
    return held


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("root", nargs="?", default=os.path.join(os.path.expanduser("~"), ".claude", "projects"),
                    help="a Claude Code transcripts' folder (default: ~/.claude/projects)")
    ap.add_argument("--policy", default=DEFAULT_POLICY, help="a policy file (default: the dev pack)")
    a = ap.parse_args(argv)
    engine = load_policy(a.policy)
    rules = {r["id"] for sec in SECTIONS for r in engine.policy.get(sec, []) if r.get("from") == "untrusted"}
    files = sorted(glob.glob(os.path.join(a.root, "**", "*.jsonl"), recursive=True))
    counts = collections.Counter()
    for path in files:
        for name, rule, source in replay(path, engine, rules):
            counts[rule, name, source] += 1
            print(f"{os.path.relpath(path, a.root)}: {rule} held {name} (untrusted from {source})")
    print(f"{len(files)} transcripts, {sum(counts.values())} calls held by {', '.join(sorted(rules)) or 'no rule'}")
    for (rule, name, source), n in counts.most_common():
        print(f"  {n:5}  {rule}  {name}  untrusted from {source}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
