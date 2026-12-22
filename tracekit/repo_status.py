"""`tracekit status --repo [PATH]`: which AI coding tools a repository is set up for, and which of them Tracekit
recorded there (#1428).

The marks (`MARKS`) are names at the top of the working tree: a hint of what someone set up, not proof that it ran. Only
the names are read: no file is opened, no link followed, nothing written. The runs are the verified ones, each counted
once: those of the dev signer's store (checked as `tracekit report` checks them) and of the v1 ledger. One that doesn't
verify is left out and named.

A run is matched by the working directory it started in, never by a mark. v1 signs it (`run.start`'s `cwd`). A v2
record signs none: Claude Code's is in the first transcript line the content vault keeps, which `content` opens (one
signed content.accessed a run), and the other apps' v2 runs have none. The HEAD a v2 run's looks saw backs up a match
and never makes one, since every clone of a repository has the same commits. A run with no working directory is "can't
tell", not "no runs"."""
import bisect
import itertools
import os
import subprocess

from . import client, observe, proof, report, view
from .core import one_line
from .findings_v2 import _tailer
from .ledger import read_records
from .signer.pipeline import SIGNER_RUN
from .storage.base import StorageCorrupt, StorageUnavailable
from .workspace import _root

# agent (as its hook names its runs) -> (the tool, {name at the top of a repository: the tool's own page about it}); a
# folder's name ends in a slash
MARKS = {
    "claude-code": ("Claude Code", {"CLAUDE.md": "https://code.claude.com/docs/en/memory",
                                    ".claude/": "https://code.claude.com/docs/en/memory"}),
    "cursor": ("Cursor", {".cursor/": "https://cursor.com/docs/rules"}),
    "codex": ("Codex", {"AGENTS.md": "https://learn.chatgpt.com/docs/agent-configuration/agents-md",
                        ".codex/": "https://learn.chatgpt.com/codex/config-file/config-basic"}),
}
SHARED = {"AGENTS.md": "a shared convention, not proof of Codex"}
HINT = ("the marks are names on disk, a hint of what someone set up and not proof that it ran; a tool with a mark and "
        "no runs may be working untraced")
PURPOSE = "tracekit status --repo"
NAMED = 5   # runs left out that the line names; --json has them all


def _git(args, cwd, stdin=None):
    """git's stdout, or None when it fails or isn't there; a partial clone fetches nothing for it."""
    try:
        p = subprocess.run(["git", *args], cwd=cwd, input=stdin, capture_output=True, text=True, timeout=60,
                           check=False, env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout if p.returncode == 0 else None


def _marks(top):
    """{agent: the names of its marks at the top of the repository}, by name alone."""
    with os.scandir(top) as entries:
        names = {e.name for e in entries}
    found = {agent: [m for m in marks if m.rstrip("/") in names] for agent, (_, marks) in MARKS.items()}
    return {agent: marks for agent, marks in found.items() if marks}


def _here(cwd, top):
    """Whether a run that started in `cwd` was in the repository at `top` (a real path): `cwd`, as recorded or as its
    real path (macOS's /tmp and /var are links), is `top` or under it, and its real path is in no other repository (one
    nested in `top`, or one a link in `top` leads to)."""
    real, base = os.path.realpath(cwd), os.path.join(os.path.normcase(top), "")
    root = _root(real)
    return any(os.path.join(os.path.normcase(f), "").startswith(base) for f in (real, os.path.normpath(cwd))) and (
        root is None or os.path.normcase(root) == os.path.normcase(top))


def _v2_runs(cfg, agents, content, say, vault):
    """([(agent, cwd or None, heads)] of the store's verified runs of `agents`, [each one left out], whether the store
    itself verifies). `vault`: told why the content vault opened no line."""
    found, first = [], []

    def select(r, size, problem, edited):
        chosen = []
        for key, run in sorted(r.runs.items()):
            why = edited.get(key) or problem and report.STORE_FAILED
            d = next(r.iter_range(run["seqs"][0], run["seqs"][0] + 1))["event"].get("data")
            agent = d.get("agent") if isinstance(d, dict) else None
            name = agent.get("name") if isinstance(agent, dict) else None
            if key[1] != SIGNER_RUN[1] and name in agents or edited.get(key):
                covered = 0 if why else bisect.bisect_left(run["seqs"], size)
                chosen.append(({"run_id": key[1], "agent": name if isinstance(name, str) else None,
                                "verdict": "failed" if why else "pending",
                                "detail": why or "no checkpoint covers it yet"}, key, covered))
        return [row for row, *_ in chosen], [x for x in chosen if x[2]]

    def on_verified(row, key, rep, records):
        found.append([row["agent"], None, proof._heads(records)])
        first.append([x for x in records if x["event"]["type"] == "model.exchange"][:1])

    vkeys, _ = view.store_trust(cfg)
    store, rows, _ = report.verify_store(cfg, vkeys, select, on_verified=on_verified, say=say)
    ok = store["verdict"] == "verified"
    if content and ok:   # no read signs a content.accessed onto a store that fails its check
        for run, records in zip(found, first):
            if records:
                opened, _, status, detail = proof._read_vault(records, report.running, purpose=PURPOSE)
                body = opened.get(records[0]["event"]["run_seq"])
                run[1] = body["entry"].get("cwd") if _tailer(body) else None
                if status != "ok":
                    vault.append("Claude Code's transcript lines: the content vault didn't open them "
                                 f"({status}: {detail})")
                    break
    return found, [x for x in rows if x["verdict"] != "verified"], ok


def _v1_runs(path, agents):
    """_v2_runs for the v1 ledger at `path`, which verifies whole or not at all."""
    n, problems, _ = observe.verify_ledger(path)
    runs = {}
    for _, rec, _ in itertools.islice(read_records(path), None if problems else n):   # none written since the check
        e = (rec or {}).get("event") or {}
        if e.get("type") == "run.start" and (e["data"].get("agent") or {}).get("name") in agents:
            runs.setdefault(e["run_id"], (e["data"]["agent"]["name"], e["data"].get("cwd"), set()))
    if not problems:
        return list(runs.values()), [], True
    return [], [{"run_id": rid, "agent": agent, "verdict": "failed", "detail": f"the v1 ledger: {problems[0]}"}
                for rid, (agent, *_) in runs.items()], False


def build(path=".", content=False, say=None):
    """The answer as a dict (`text` prints it). ValueError when `path` is in no git work tree."""
    out = _git(["rev-parse", "--show-toplevel"], path)
    if not out:
        raise ValueError(f"{path} is not in a git work tree")
    top = os.path.realpath(out.rstrip("\n"))
    marks, sources, runs, left, unread, vault, read, ok = _marks(top), [], [], [], [], [], [], True
    if marks:
        try:
            system = client.system_config()
        except client.SystemConfigError as e:
            system = str(e)
        if system:
            unread.append(system if isinstance(system, str) else
                          "system mode's signer keeps its records as its own user, so they aren't read here")
        else:
            ledger = observe.ledger_path()[0]
            if os.path.exists(ledger):
                sources.append((ledger, lambda: _v1_runs(ledger, marks)))
        data = report.autospawn.data_dir()
        if os.path.exists(os.path.join(data, "log.vkey")):
            sources.append((data, lambda: _v2_runs({"data_dir": data}, marks, content, say, vault)))
    for source, get in sources:
        try:
            found, bad, verified = get()
        except (OSError, ValueError, KeyError, TypeError, AttributeError, StorageCorrupt, StorageUnavailable) as e:
            unread.append(f"{source} can't be read ({type(e).__name__}: {one_line(e)[:200]})")
            continue
        read.append(source)
        runs, left, ok = runs + found, left + bad, ok and verified
    heads = sorted(h for h in set().union(*(h for *_, h in runs)) if proof._HEX_SHA.fullmatch(h))
    said = _git(["cat-file", "--batch-check"], top, "".join(f"{h}\n" for h in heads)) if heads else None
    known = {x.split()[0] for x in (said or "").splitlines() if x.split()[1:2] == ["commit"]}
    tools = []
    for agent, names in marks.items():
        mine = [(cwd, bool(h & known)) for a, cwd, h in runs if a == agent]
        here = [h for cwd, h in mine if isinstance(cwd, str) and os.path.isabs(cwd) and _here(cwd, top)]
        lost = [h for cwd, h in mine if not (isinstance(cwd, str) and os.path.isabs(cwd))]
        tools.append({"tool": MARKS[agent][0], "agent": agent,
                      "marks": [{"name": m, "docs": MARKS[agent][1][m], **({"note": SHARED[m]} if m in SHARED else {})}
                                for m in names],
                      "state": "recorded" if here else "unknown" if lost or unread else "none",
                      "runs": len(here), "also_by_head": sum(here), "no_cwd": len(lost), "no_cwd_by_head": sum(lost),
                      "left_out": sum(x["agent"] == agent for x in left)})
    ok = ok and all(x["verdict"] == "pending" for x in left)
    if not content and any(t["agent"] == "claude-code" and t["no_cwd"] for t in tools):
        vault.append("Claude Code's transcript lines, which name the working directory of its v2 runs (--content)")
    return {"repository": top, "tools": tools, "read": read, "unread": unread, "vault": vault, "left_out": left,
            "verified": ok, "hint": HINT}


def _runs(n):
    return f"{n:,} verified run{'s' * (n != 1)}"


def _state(t, unread):
    """What a person reads of one tool's runs."""
    n, lost, head = t["runs"], t["no_cwd"], t["no_cwd_by_head"]
    seen = f"; {head:,} saw a commit this repository has, as any clone of it would" if head else ""
    if t["state"] == "recorded":
        how = "working directory only" if not t["also_by_head"] else \
            f"working directory, {t['also_by_head']:,} also by a signed HEAD"
        said = f"{_runs(n)} recorded here (matched by {how})" + (
            f"; can't tell for {lost:,} more with no working directory{seen}" if lost else "")
    elif lost:
        said = f"can't tell: no attributable repo path ({_runs(lost)} with no working directory{seen})"
    elif t["state"] == "unknown":
        said = f"can't tell: {unread[0]}"
    else:
        said = "no matching runs recorded"
    return said + (f"; {t['left_out']:,} left out, not verified" if t["left_out"] else "")


def text(doc):
    lines = [f"{'repository':<12}{doc['repository']}"]
    if not doc["tools"]:
        names = [m for _, marks in MARKS.values() for m in marks]
        return "\n".join(lines + [f"{'tools':<12}no marks of {', '.join(t for t, _ in MARKS.values())} at its top "
                                  f"({', '.join(names)})"])
    for t in doc["tools"]:
        marks = ", ".join(m["name"] + (f", {m['note']}" if "note" in m else "") for m in t["marks"])
        lines.append(f"{t['tool']:<12}present in the repo ({marks}); {_state(t, doc['unread'])}")
    left = doc["left_out"]
    if left:
        named = [one_line(f"{x['run_id']} ({x['agent'] or '?'}, {x['verdict']}: {x['detail']})") for x in left[:NAMED]]
        more = f", and {len(left) - NAMED:,} more (--json)" if len(left) > NAMED else ""
        lines.append(f"{'left out':<12}{len(left):,} run{'s' * (len(left) != 1)} not verified: "
                     f"{', '.join(named)}{more}")
    lines += [f"{'not read':<12}{x}" for x in doc["unread"] + doc["vault"]]
    lines.append(f"{'runs from':<12}{', '.join(doc['read']) or 'nowhere: nothing to read here'}")
    lines.append(f"{'note':<12}{doc['hint']}")
    return "\n".join(lines)
