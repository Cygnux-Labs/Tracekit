"""Tips: what each step of a coding agent cost, and how to cut it, for `tracekit view`'s TIPS page (docs/viewer.md#tips)
and `tracekit tips` (main).

Three tips, each worked out from what the agents' own records show, over the last WINDOW_S:

1. context: every step sends the agent's whole context again. Each long main session's real context growth is
   replayed with an earlier compaction point, each step keeping its real cache behaviour, which estimates what
   compacting there would have cost instead.
2. cache: a wait longer than the prompt cache lasts (each cache write says whether it lasts 5 minutes or 1 hour,
   counted from the start of the request that last read or wrote it) makes the next step write the whole context
   again; bounded polls would have kept the cache.
3. holds: calls held for a person that nobody answered, where they ran (the main session or a subagent) and how long
   they blocked the agent.

Token counts come from signed records where those carry them (a model.exchange response's `usage`: the LLM gateway's,
an SDK integration's, the transcript tailer's, signed as each Claude Code turn was read) and from Claude
Code's transcripts and Codex CLI's session files, read-only as `tracekit audit` reads them, where none does. A signed
step the transcripts also hold counts once, at its signed counts, in the transcript's place (which agent took it, when,
and how long each cache write lasts, which no signed record says): matched by its message id (the tailer's), a
tool_use id, or identical token counts within MATCH_S (the gateway signs each exchange under an id of its own, and a
message without tool calls has no tool_use id). A signed Codex run its session files also hold counts once, from the
sessions. Holds come only from signed records; a transcript adds how long each one blocked the agent and where it ran,
joined by its tool_use_id. Each tip names every source its figures came from, and each step says its own (`src`).
Dollars are Anthropic's and OpenAI's list prices (PRICES), not what a subscription bills. No network, no model.
"""
import collections
import json
import math
import os
import re
import statistics
import threading
import time

from . import lessons
from . import usage as token_usage
from .audit import _entry_time, _iter_transcripts, _safe_open
from .hook import transcript_entries
from .signer.service import _escaped
from .usage import Prices, _int
from .why import import_v2

# Anthropic's list prices, USD per million tokens, as of 2026-11-05: https://platform.claude.com/docs/en/about-claude/pricing
# Cache writes cost 1.25x input for the 5-minute lifetime and 2x for 1 hour; reads 0.1x input, except where shown:
# https://platform.claude.com/docs/en/build-with-claude/prompt-caching. A model matches by its exact name, then by the
# longest glob (usage.Prices.rate); a model with no row is left out with a note naming it, never given a guessed price.
# lean: Haiku 5.5's row is its price for prompts up to 100K tokens ($0.50 / $2.50 beyond); split the row by prompt size
# if Haiku agents with longer prompts show up
_OPUS4 = {"input": 5, "output": 25, "cache_read": 0.5, "cache_write": 6.25, "cache_write_1h": 10}
_FABLE = {"input": 10, "output": 50, "cache_read": 1, "cache_write": 12.5, "cache_write_1h": 20}
PRICES = {"currency": "USD", "per": 1_000_000, "as_of": "2026-11-07", "models": {
    "claude-fable-5-1*": {**_FABLE, "cache_read": 0.25}, "claude-mythos-5-1*": {**_FABLE, "cache_read": 0.25},
    "claude-fable-5*": _FABLE, "claude-mythos-5*": _FABLE,
    "claude-opus-5-5*": {"input": 4, "output": 20, "cache_read": 0.2, "cache_write": 5, "cache_write_1h": 8},
    "claude-opus-5*": _OPUS4, "claude-opus-4-[678]*": _OPUS4,
    "claude-sonnet-5*": {"input": 2, "output": 10, "cache_read": 0.2, "cache_write": 2.5, "cache_write_1h": 4},
    "claude-sonnet-4-6*": {"input": 3, "output": 15, "cache_read": 0.3, "cache_write": 3.75, "cache_write_1h": 6},
    "claude-haiku-5-5*": {"input": 0.1, "output": 0.5, "cache_read": 0.01, "cache_write": 0.125, "cache_write_1h": 0.2},
    "claude-haiku-4-5*": {"input": 1, "output": 5, "cache_read": 0.1, "cache_write": 1.25, "cache_write_1h": 2}}}
# OpenAI's list prices, USD per million tokens, as of 2026-11-07: https://developers.openai.com/api/docs/pricing (standard
# processing; Batch is half). OpenAI's cache lifetimes are 30 minutes and 12 hours: the 30-minute write is priced
# here as the API's default write (`cache_write`) and the 12-hour one as `cache_write_1h`, so the cache tip's 1-hour
# replay is a lower bound for a 12-hour write. Cached input is a read at `cache_read`. A model with no row is left
# out with a note naming it, never given a guessed price.
# lean: the page doubles input, cached and write prices above 272K input tokens (the long sessions the context tip is
# about); split the rows by prompt size if such sessions show up. GPT-5.6 Sol's row is its promotional price, which
# ends 2026-11-30; re-check it after that.
PRICES["models"].update({
    "gpt-6-astra*": {"input": 10, "output": 50, "cache_read": 1, "cache_write": 12.5, "cache_write_1h": 25},
    "gpt-6-rosalind*": {"input": 15, "output": 75, "cache_read": 1.5, "cache_write": 18.75, "cache_write_1h": 37.5},
    "gpt-6-cyber*": {"input": 20, "output": 100, "cache_read": 2, "cache_write": 25, "cache_write_1h": 50},
    "gpt-6.1-sol*": {"input": 2, "output": 10, "cache_read": 0.1, "cache_write": 2.5, "cache_write_1h": 5},
    "gpt-6-sol*": {"input": 2, "output": 10, "cache_read": 0.2, "cache_write": 2.5, "cache_write_1h": 5},
    "gpt-5.6-sol*": {"input": 4, "output": 20, "cache_read": 0.4, "cache_write": 5, "cache_write_1h": 10},
    "gpt-6.1-terra*": {"input": 1, "output": 5, "cache_read": 0.05, "cache_write": 1.25, "cache_write_1h": 2.5},
    "gpt-5.6-terra*": {"input": 2, "output": 12, "cache_read": 0.2, "cache_write": 2.5, "cache_write_1h": 5},
    "gpt-6-luna*": {"input": 0.1, "output": 0.5, "cache_read": 0.01, "cache_write": 0.125, "cache_write_1h": 0.25},
    "gpt-5.6-luna*": {"input": 0.2, "output": 1.2, "cache_read": 0.02, "cache_write": 0.25, "cache_write_1h": 0.5}})
_RATES = Prices(PRICES)

WINDOW_S = 7 * 86400
MIN_STEPS = 50   # an agent shorter than this is too short to say when it should have compacted
CAPS = (100_000, 200_000, 300_000, 400_000, 500_000)   # the compaction points the replay tries
NEAR_BEST = 0.8   # the tip names the largest cap that saves at least this share of the best one's saving
SUMMARY = 20_000   # output tokens of one compaction's summary call
DROP = 0.5   # a step whose context is under half the last one's followed a compaction
REBUILT = 0.5   # a step that wrote at least half its context to cache rebuilt it
MIN_CTX = 20_000   # smaller contexts cost too little to be worth a tip
POLL_OUT = 200   # output tokens of one poll step
MARGIN = 30   # a bounded poll returns this many seconds before the cache would expire
MATCH_S = 300   # a signed step and a transcript step with the same token counts this close are one message
POINTS = 300   # most points a chart's series sends to the page
LIFE = {"5m": 300, "1h": 3600}
POLLS = {"sleep", "until", "while", "watch"}
KEYWORDS = {"for", "if", "case", "select", "function", "do", "then"}
BUILDS = {"pytest", "make", "npm", "npx", "tox", "cargo", "go", "gradle", "mvn"}
PERSON = {"AskUserQuestion", "ExitPlanMode"}   # tools that wait for a person's answer: no poll keeps that cache
COUNTS = ("in", "out", "cr", "w5", "w1h", "w")   # a step's token counts, by kind
READ_CHUNK = 1000   # records one content_get reads for lessons, its most: one signed content.accessed record each


def _ctx(s):
    return s["in"] + s["cr"] + s["w5"] + s["w1h"] + s["w"]


def _writes(s):
    return s["w5"] + s["w1h"] + s["w"]


def _write_usd(s, r):   # a write whose lifetime no record says is priced as the API's default, 5 minutes
    return ((s["w5"] + s["w"]) * r["cache_write"] + s["w1h"] * r["cache_write_1h"]) / 1e6


def _input_usd(s, r):
    return (s["in"] * r["input"] + s["cr"] * r["cache_read"]) / 1e6 + _write_usd(s, r)


def _start(s):
    """When a step's request started: its first line's time less its latency (the line before it, a tool result or a
    prompt), else its first line's time."""
    return s["t"] - s["lat"] if s["lat"] is not None else s["t"]


def _step(t, mid, model, src="transcripts"):   # a transcript is the agent's to write: a model that isn't a name is none
    """A step; `src`: where its token counts came from (FROM)."""
    return {"t": t, "t1": t, "id": mid, "model": model if isinstance(model, str) else None, "in": 0, "out": 0, "cr": 0, "w5": 0, "w1h": 0, "w": 0,
            "lat": None, "calls": [], "src": src}


def _usage(u):
    """One transcript line's `usage` as its counts of each of COUNTS. Claude Code writes a line per content block, each
    repeating the message's usage: a step keeps the largest count of each kind (_fold)."""
    split = u.get("cache_creation") if isinstance(u.get("cache_creation"), dict) else {}
    w5, w1h = _int(split.get("ephemeral_5m_input_tokens")) or 0, _int(split.get("ephemeral_1h_input_tokens")) or 0
    return (_int(u.get("input_tokens")) or 0, _int(u.get("output_tokens")) or 0,
            _int(u.get("cache_read_input_tokens")) or 0, w5, w1h,
            max(0, (_int(u.get("cache_creation_input_tokens")) or 0) - w5 - w1h))


def _family(cmd):
    """What a shell command waits on, in a few words and never its arguments: a polling loop or sleep, tests or a
    build, else the program it starts with."""
    words = str(cmd).replace("&&", " ").replace(";", " ").replace("(", " ").split()
    if POLLS & set(words) or "checks --watch" in str(cmd) or "run watch" in str(cmd):
        return "a polling loop or sleep"
    if BUILDS & {os.path.basename(w) for w in words}:
        return "tests or a build"
    words = [w for w in words if "=" not in w]
    while words and words[0] in ("cd", "env", "time", "nohup", "timeout"):
        words = words[2:] if words[0] in ("cd", "timeout") else words[1:]
    prog = os.path.basename(words[0]) if words else ""
    return f"Bash: {prog}" if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", prog) and prog not in KEYWORDS else \
        "a shell script"


def signed_steps(rows, since):
    """{agent key: agent} from the viewer's rows of signed model exchanges that carry usage (observe.Translator's
    tk_model rows), each step at its record's time, an exchange id once in a run (a line resent once the signer's
    answer was lost); each agent with its run's agent name (`name`), each step with whether an LLM gateway signed it
    for its client (`gw`: the record's source, which only a gateway's identity can give). The usage schema has no cache
    lifetime: its writes are `w`."""
    # lean: the tailer signs a Claude Code session's subagents' turns under the session's run, as agent main: without
    # the transcripts (_join) they count as the main session's steps; record which transcript a turn came from (a
    # format change) if tips must tell them apart from the store alone
    agents, seen = {}, set()
    for r in rows:
        u = r.get("usage") if r.get("event") == "tk_model" else None
        x = (r.get("v2") or {}).get("exchange_id")
        if not u or (r.get("ts") or 0) < since or x is not None and (r.get("session_id"), x) in seen:
            continue
        seen.add((r.get("session_id"), x))
        sub = r.get("agent_id")
        key = r.get("session_id", "") + ("/" + sub if sub else "")
        a = agents.setdefault(key, {"key": key, "kind": "subagent" if sub else "main", "source": "signed",
                                    "name": r.get("agent"),
                                    "label": f"{r.get('agent') or 'agent'} run {str(r.get('session_id'))[:8]}"
                                             + (f" · subagent {str(sub)[:8]}" if sub else ""), "steps": []})
        s = _step(r["ts"], x, r.get("model"), "signed")
        s.update({"in": _int(u.get("input_tokens")) or 0, "out": _int(u.get("output_tokens")) or 0,
                  "cr": _int(u.get("cache_read_input_tokens")) or 0, "w": _int(u.get("cache_creation_input_tokens")) or 0,
                  "calls": [i for i in (r.get("v2") or {}).get("tool_ids") or () if isinstance(i, str)],
                  "gw": r.get("tk_source") == "gateway"})
        a["steps"].append(s)
    for a in agents.values():
        a["steps"].sort(key=lambda s: s["t"])
    return agents


def _result_text(content):
    """A tool result's text (a string, or its text blocks), its first 4,096 characters."""
    if isinstance(content, list):
        content = "\n".join(b["text"] for b in content if isinstance(b, dict) and isinstance(b.get("text"), str))
    return content[:4096] if isinstance(content, str) else None


class Transcripts:
    """What read_transcripts parsed of each Claude Code transcript, kept in memory between reads by the process that
    serves the TIPS page (Page): {(root, path): _File}. Nothing is written anywhere. A read changes no _File and
    replaces `files` whole when it ends, so two reads at once each see a complete one (Page's lock keeps them to one at
    a time, so that none parses again what another just did)."""

    def __init__(self):
        self.files = {}


# a file's lstat when it was read (_stat); the bytes of its complete lines read; the
# window's start then; its records (_record) from there on; those of a last line without its newline
_File = collections.namedtuple("_File", "stat offset since records tail")


def _stat(st):   # ctime too: no process sets it, and a chmod or a rewrite put back to its mtime still changes it
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _record(e, since, skip=()):
    """What _fold reads of one transcript line's entry (transcript_entries) from `since` on, else None: an assistant
    line as ("a", t, message id, model, _usage, its calls as (id, tool, family, cwd)), but none for a message id in
    `skip`; a user line as ("u", t, its tool results as (tool_use id, failed, error text))."""
    at = e and _entry_time(e)
    if at is None or at.timestamp() < since:
        return None
    t, m = at.timestamp(), e.get("message") if isinstance(e.get("message"), dict) else {}
    blocks = [b for b in m.get("content") or () if isinstance(b, dict)] if isinstance(m.get("content"), list) else []
    if e.get("type") == "assistant":
        mid, model = m.get("id"), m.get("model")
        if not isinstance(mid, str) or mid in skip or not isinstance(m.get("usage"), dict) or \
                model == "<synthetic>":   # an error's stand-in
            return None
        cwd, uses = e.get("cwd") if isinstance(e.get("cwd"), str) else None, []
        for b in blocks:
            if b.get("type") == "tool_use" and isinstance(b.get("id"), str):
                inp = b.get("input") if isinstance(b.get("input"), dict) else {}
                uses.append((b["id"], str(b.get("name")), _family(inp.get("command", "")) if b.get("name") == "Bash"
                             else str(b.get("name")), cwd))
        return "a", t, mid, model, _usage(m["usage"]), uses
    if e.get("type") == "user":
        results = []
        for b in blocks:
            if b.get("type") == "tool_result" and isinstance(b.get("tool_use_id"), str):
                failed = b.get("is_error") is True
                results.append((b["tool_use_id"], failed, _result_text(b.get("content")) if failed else None))
        return "u", t, results
    return None


def _records(f, since, skip=()):   # the records (_record) of f's lines from its position, its last line ended or not
    return filter(None, (_record(e, since, skip) for _, e in transcript_entries(f, final=True)))


def _parse(f, since, out):
    """Append the records (_record) of f's complete lines from its position to `out` -> (their bytes, the records of a
    last line without its newline: read as a finished file's last line, kept apart until it ends)."""
    at, n = f.tell(), 0
    for size, e in transcript_entries(f):
        n += size
        r = _record(e, since)
        if r:
            out.append(r)
    if f.tell() == at + n:
        return n, []
    f.seek(at + n)
    return n, list(_records(f, since))


def _fold(records, key, project, seen, calls, mine):
    """Fold one transcript file's records (_record), in its order, into `mine`: its steps by message id. `seen` holds
    the message ids the files read before it counted, and `calls` their calls: a resumed session's file repeats its
    earlier messages, which count once, in the first file to hold them."""
    last_user = None
    for r in records:
        if r[0] == "a":
            _, t, mid, model, usage, uses = r
            if mid in seen:
                continue
            s = mine.get(mid)
            if s is None:
                s = mine[mid] = _step(t, mid, model, "transcripts")
                s["lat"] = t - last_user if last_user is not None else None
            for k, v in zip(COUNTS, usage):
                s[k] = max(s[k], v)
            s["t1"] = max(s["t1"], t)
            for i, tool, family, cwd in uses:
                calls[i] = {"id": i, "agent": key, "tool": tool, "t0": t, "t1": None, "family": family,
                            "project": project, "cwd": cwd}
                s["calls"].append(i)
            last_user = None
        else:
            for tid, failed, text in r[2]:
                c = calls.get(tid)
                if c and c["t1"] is None:
                    c["t1"] = r[1]
                    if failed:   # what failed, for a fix lesson's error line
                        c["error"] = text
            last_user = r[1]


def read_transcripts(root, since, cache=None):
    """Claude Code's transcripts under root, read-only (audit's walk: no symlink followed, nothing written), from
    `since` on -> (agents, calls, files read, unreadable): one agent per transcript file (a session's main file, or one
    of its subagents'), each step a message (by id: a resumed session's file repeats its earlier ones, counted once);
    calls: tool_use id -> {id, agent, tool, family, t0, t1, project (the folder under root), cwd, error (a failed
    call's result text, for lessons)}. Without `cache` each file is folded as it is read, in one pass. With `cache` (a
    Transcripts), a file read before is parsed again only from where that read stopped, when it has only grown since
    (the same inode, a larger size, an mtime not earlier, the window not earlier), else from its start; every file's
    records are then folded again."""
    # lean: a refresh still folds every record in the window again (a 1 GB folder: 1.4 s of a fresh read's 14 s CPU,
    # with 130 MB of records kept); keep each file's steps too if a team's week outgrows that. A file that grew under
    # the same inode is taken to be one Claude Code appended to: one rewritten in place to a larger size, or a new file
    # given a freed inode number, keeps its old start until it shrinks, is replaced or leaves the window
    real = os.path.realpath(root)
    agents, calls, seen, unreadable, files, kept = {}, {}, set(), [], 0, {}
    for path, session in _iter_transcripts(root, unreadable):
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if st.st_mtime < since:   # not written in the window: nothing in it can be
            continue
        sub = "subagents" in os.path.relpath(path, root).split(os.sep)
        project = os.path.relpath(path, real).split(os.sep)[0]   # the walk's paths are real ones
        name = os.path.basename(path)[:-len(".jsonl")]
        key = session + ("/" + name if sub else "")
        mine, records = {}, []
        old = cache.files.get((real, path)) if cache else None
        if old and old.stat == _stat(st) and since >= old.since:
            kept[real, path] = got = old if since == old.since else old._replace(
                since=since, records=[r for r in old.records if r[1] >= since],
                tail=[r for r in old.tail if r[1] >= since])
            records = got.records + got.tail
        else:
            f, err = _safe_open(path)
            if err:
                unreadable.append({"path": path, "error": err})
                continue
            try:
                if not cache:   # nothing kept: a message an earlier file counted is passed over before its usage is read
                    _fold(_records(f, since, seen), key, project, seen, calls, mine)
                else:
                    cur = _stat(os.fstat(f.fileno()))
                    grown = old and old.stat[:2] == cur[:2] and cur[2] > old.stat[2] and cur[2] >= old.offset and \
                        cur[3] >= old.stat[3] and since >= old.since
                    if grown:
                        f.seek(old.offset)
                        records = [r for r in old.records if r[1] >= since]
                    n, tail = _parse(f, since, records)
                    kept[real, path] = _File(cur, n + (old.offset if grown else 0), since, records, tail)
                    records = records + tail
            except OSError as x:   # what was read counts, and is read again next time
                unreadable.append({"path": path, "error": f"cannot read: {x}"})
            finally:
                f.close()
        files += 1
        _fold(records, key, project, seen, calls, mine)
        seen.update(mine)
        if mine:
            a = agents.setdefault(key, {"key": key, "kind": "subagent" if sub else "main", "source": "transcripts",
                                        "label": (f"subagent {name[6:14]} of session {session[:8]}" if sub else
                                                  f"session {session[:8]}"), "steps": []})
            a["steps"] += mine.values()
    if cache:
        cache.files = {**{k: v for k, v in cache.files.items() if k[0] != real}, **kept}
    for a in agents.values():
        a["steps"].sort(key=lambda s: s["t"])
    return agents, calls, files, unreadable


def read_codex_sessions(root, since):
    """Codex CLI's session files under root (~/.codex/sessions), read-only, from `since` on -> (agents, files read,
    unreadable): one agent per rollout file, keyed by its session_meta's payload.id (the root thread's id is repeated
    in every subagent's file, so keying on that would merge them), each step a token_usage_record (confirmed from real
    sessions: payload.usage carries input_tokens, cached_input_tokens, cache_write_input_tokens and output_tokens,
    the reasoning included; input_tokens already counts the cached and written ones, so a step's own input is the
    rest: usage.from_codex maps it, as the hook signs it). The model is the file's last turn_context. A usage record
    names no cache lifetime, so its writes are `w` (priced at the API's default write), and no call ids are read yet,
    nor request latencies, so a Codex agent keeps no call and the holds tip covers none of them."""
    agents, unreadable, files = {}, [], 0
    if not root or not os.path.isdir(root):
        return agents, files, unreadable
    for path, session in _iter_transcripts(root, unreadable):
        try:
            if os.lstat(path).st_mtime < since:   # not written in the window: nothing in it can be
                continue
        except OSError:
            continue
        f, err = _safe_open(path)
        if err:
            unreadable.append({"path": path, "error": err})
            continue
        files += 1
        name, mine, seen, model, sid, sub = os.path.basename(path)[:-len(".jsonl")], [], set(), None, None, False
        try:
            for _n, e in transcript_entries(f, final=True):   # a rollout file is JSON lines, but read the safe way
                if not isinstance(e, dict):
                    continue
                p = e.get("payload")
                if not isinstance(p, dict):
                    continue
                if e.get("type") == "session_meta":
                    sid = p.get("id") if isinstance(p.get("id"), str) else sid
                    src = p.get("source")   # an object ("subagent": {...}) in real rollouts, a string in old ones
                    sub = "subagent" in src if isinstance(src, dict) else "subagent" in str(src or "").lower()
                elif e.get("type") == "turn_context" and isinstance(p.get("model"), str):
                    model = p["model"]
                elif e.get("type") == "token_usage_record" and isinstance(p.get("usage"), dict):
                    at, u = _entry_time(e), p["usage"]
                    rid = p.get("response_id")
                    if at is None or at.timestamp() < since:
                        continue
                    if isinstance(rid, str):
                        if rid in seen:   # a response id seen twice in a file counts once
                            continue
                        seen.add(rid)
                    s = _step(at.timestamp(), rid if isinstance(rid, str) else None, model, "codex")
                    c = token_usage.from_codex(u) or {}   # what the hook signs; an empty record is still a zero step
                    s["in"] = c.get("input_tokens") or 0
                    s["out"] = max(s["out"], c.get("output_tokens") or 0)
                    s["cr"] = max(s["cr"], c.get("cache_read_tokens") or 0)
                    s["w"] = max(s["w"], c.get("cache_write_tokens") or 0)
                    mine.append(s)
        except OSError as x:
            unreadable.append({"path": path, "error": f"cannot read: {x}"})
        finally:
            f.close()
        if mine:
            key = sid or session or name
            a = agents.setdefault(key, {"key": key, "kind": "subagent" if sub else "main", "source": "codex",
                                        "label": f"session {key[:8]}", "steps": []})
            a["steps"] += mine
    for a in agents.values():
        a["steps"].sort(key=lambda s: s["t"])
    return agents, files, unreadable


def held_calls(rows, since):
    """The calls held for a person (signed decisions `ask`) in the viewer's rows, as view.review counts them, each with
    when a person (or an agent approver) first answered its approval request, from the signed approval records:
    [{id, t, run, agent, sub, tool, rules, answered}]. The agent's retry of a held call is that call: with its id,
    why.import_v2.held_calls folds it; with another, under the held call's approval, that approval's rows name the held
    call (`held`)."""
    runs = collections.defaultdict(list)   # a call id is unique only within its run
    for r in rows:
        v = r.get("v2") or {}
        if v.get("run_seq") is not None and (r.get("event") == "PreToolUse" or v.get("type", "").startswith("approval")):
            runs[r.get("tenant"), r.get("session_id")].append(r)
    out = []
    for recs in runs.values():
        # each row as the record held_calls reads: view.Translator's rows name its call, attempt and approval
        folds, owners = import_v2.held_calls([{"event": {
            "type": r["v2"]["type"], "run_seq": r["v2"]["run_seq"], "attempt": r["v2"].get("attempt"),
            "ext": ({"approval.decision": r["v2"]["decision_id"]}
                    if r["v2"].get("type") == "approval.consumed" and r["v2"].get("decision_id") else {}),
            "data": {"tool_use_id": r["v2"].get("tool_use_id"), "tool": r.get("tool_name"),
                     "decision": r["v2"].get("decision"), "decision_id": r["v2"].get("decision_id"),
                     "approval_id": r["v2"].get("approval_id")}}} for r in recs])
        latest, answered = {}, {}   # (call id, attempt) and call id -> its latest decision; a held call -> its answer
        for r in recs:
            v = r["v2"]
            if r["event"] == "PreToolUse":
                latest[v.get("tool_use_id")] = latest[v.get("tool_use_id"), v.get("attempt")] = v["run_seq"]
            elif v.get("held"):   # the retry with another id: no hold of its own
                folds[latest.get(v["tool_use_id"] if v.get("attempt") is None else (v["tool_use_id"], v["attempt"]))] = None
            if v["type"] == "approval" and v.get("approval") in ("approve", "reject") and v.get("approval_id") in owners:
                held = owners[v["approval_id"]]
                answered[held] = min(answered.get(held, r["ts"]), r["ts"])
        # the rules that held it, as report._placed places them: not one of another section (a flag) that also matched
        out += [{"id": r.get("tool_use_id"), "t": r["ts"], "run": r.get("session_id"), "sub": bool(r.get("agent_id")),
                 "agent": r.get("agent"), "tool": r.get("tool_name"),
                 "rules": [x for x in r["v2"].get("rules") or [] if (r["v2"].get("secs") or {}).get(x["id"], "ask") == "ask"],
                 "answered": answered.get(r["v2"]["run_seq"])}
                for r in recs if r["event"] == "PreToolUse" and r["v2"].get("decision") == "ask"
                and r["v2"]["run_seq"] not in folds and (r.get("ts") or 0) >= since]
    return out


def _series(values, n=POINTS):
    """At most n points of a per-step series, each the mean of its stretch of steps: the area under the line stays the
    series' sum, so what the chart shades between two series is to scale. -> (first step of each point, values)."""
    k = max(1, math.ceil(len(values) / n))
    return list(range(0, len(values), k)), [round(statistics.fmean(values[i:i + k])) for i in range(0, len(values), k)]


def replay(steps, cap, post, r, w_rate):
    """The input side of `steps` (USD) had the agent compacted whenever its context passed `cap`: each step adds the
    tokens it really added (after a real compaction, its growth from `post`); a compaction drops the context to `post`
    and costs a summary call and a cache write of what is left (`w_rate` USD per million). The summary call sends the
    context: what was cached at the step's re-read price and the step's new part at `w_rate`, or, when the step was a
    rebuild (its cache had expired), all of it at the step's own price per token; and it writes SUMMARY tokens. Each
    other step keeps its real cache behaviour: one that sent at least REBUILT of its context
    fresh (a cache rebuild, or a call with no cache; not the step after a real compaction) re-pays the whole replayed
    context as it paid its own; any other reads from cache what it did not send fresh. A context that shrinks by less
    than half (an agent trimming itself, cleared tool results) shrinks the replay's by the same share. A re-read is
    priced as the step paid for its context (a cache read, or input for a step with no cache). So a cap above every
    context replays the real cost. -> (USD, compactions, the context of each step)."""
    usd, cur = _input_usd(steps[0], r), _ctx(steps[0])
    prev, n, ctx = cur, 0, [cur]
    for s in steps[1:]:
        real, fresh = _ctx(s), s["in"] + _writes(s)
        compacted = real < DROP * prev
        nxt = cur + max(0, real - post) if compacted else cur + real - prev if real >= prev else cur * real / prev
        delta, prev, cur = nxt - cur, real, max(0, nxt)
        reread = r["cache_read"] if s["cr"] else r["input"]
        rebuild = real and not compacted and fresh >= REBUILT * real
        if cur > cap:
            sent = cur * _input_usd(s, r) * 1e6 / real if rebuild else \
                (cur - max(0, delta)) * reread + max(0, delta) * w_rate
            usd += (sent + SUMMARY * r["output"] + post * w_rate) / 1e6
            cur, n = post, n + 1
        elif compacted:   # the replay didn't compact here: it reads its context and adds what the step added
            usd += ((cur - delta) * reread + delta * w_rate) / 1e6
        elif rebuild:
            usd += _input_usd(s, r) * cur / real
        else:
            usd += (max(0, cur - fresh) * r["cache_read"] + s["in"] * r["input"]) / 1e6 + _write_usd(s, r)
        ctx.append(cur)
    return usd, n, ctx


def _dur(s, down=False):
    """A duration in plain words, as the page writes one (its tipDur): "45 s", "5 min 29 s" (under 10 minutes, where the
    seconds still matter), "42 min", "1 h 5 min"; `down`: never rounded up (a limit to stay under)."""
    s = math.floor(s) if down else round(s)
    if s < 60:
        return f"{s} s"
    if s < 600:
        return f"{s // 60} min" + (f" {s % 60} s" if s % 60 else "")
    m = s // 60 if down else round(s / 60)
    return f"{m} min" if m < 60 else f"{m // 60} h" + (f" {m % 60} min" if m % 60 else "")


def _shown(path):
    """A path as the page shows it: under the home folder (expanduser's, as audit.default_root finds it) as ~/..., with
    forward slashes on every OS. Home is looked for among the real path's folders as the same folder (samefile: device
    and inode), so a symlink (macOS's /var), a Windows short name (RUNNER~1) or another case of it still counts, on a
    filesystem that ignores case as well as on Windows."""
    home, cur, rest = os.path.expanduser("~"), os.path.realpath(path), []
    while True:
        try:
            if os.path.samefile(cur, home):
                return "~" + "".join("/" + x for x in reversed(rest))
        except OSError:   # a folder that can't be read, or no home: not under it
            pass
        up = os.path.dirname(cur)
        if up == cur:
            return path
        rest.append(os.path.basename(cur))
        cur = up


def _money(v):
    """Dollars as the page writes them (its tipUsd): whole dollars from $100, cents from $0.10, else two significant
    digits; a negative sum is what it costs more."""
    if v < 0:
        return f"costs {_money(-v)} more"
    if v == 0:
        return "$0"
    if v < 0.0001:
        return "under $0.0001"
    return f"${v:.2g}" if v < 0.1 else f"${v:,.2f}" if v < 100 else f"${v:,.0f}"


def _about(v):
    """An estimated saving in words: about $X, or nothing (and what it would cost more)."""
    return f"about {_money(v)}" if v >= 0.005 else "nothing" + (f": it would cost {_money(-v)} more" if v < 0 else "")


def _k(n):
    return f"{n / 1000:,.0f}k"


FROM = {"signed": "signed records", "transcripts": "Claude Code's transcripts (read-only)",
        "codex": "Codex's session files (read-only)"}


def _from(kinds):
    return " and ".join(FROM[k] for k in ("signed", "transcripts", "codex") if k in kinds)


def context_tip(agents):
    """Tip 1: what compacting earlier would have cost, replayed on each long main session's real context growth."""
    tip = {"id": "context", "ok": False}
    mains = [a for a in agents if a["kind"] == "main"]   # a subagent can't be told to compact
    long = [a for a in mains if len(a["steps"]) >= MIN_STEPS]
    if not long:
        most = max((len(a["steps"]) for a in mains), default=0)
        tip["why"] = (f"No main session made {MIN_STEPS} steps or more (the longest made {most}): too short to say "
                      "when it should have compacted." if mains else "No main session's steps with token counts were "
                      "read.")
        return tip
    rows, unpriced = [], set()
    for a in long:
        model = collections.Counter(s["model"] for s in a["steps"]).most_common(1)[0][0]
        r = _RATES.rate(model)
        if r is None:
            unpriced.add(str(model))
            continue
        steps = [s for s in a["steps"] if s["model"] == model]   # a side call to another model has its own context
        ctx = [_ctx(s) for s in steps]
        drops = [i for i in range(1, len(ctx)) if ctx[i] < DROP * ctx[i - 1] and ctx[i - 1] > CAPS[0]]
        post = statistics.median(ctx[i] for i in drops) if drops else ctx[0] + SUMMARY
        writes = sum(_writes(s) for s in steps)
        w_rate = sum(_write_usd(s, r) for s in steps) * 1e6 / writes if writes else r["input"]   # no cache: re-sent
        actual = sum(_input_usd(s, r) for s in steps)
        rows.append({"a": a, "r": r, "model": model, "ctx": ctx, "steps": steps, "drops": drops, "post": post,
                     "actual": actual, "replays": {cap: replay(steps, cap, post, r, w_rate) for cap in CAPS
                                                   if cap < max(ctx)}})
    if not rows:
        tip["why"] = f"No price for {', '.join(sorted(unpriced))}: the tips price Anthropic's and OpenAI's models only (tracekit/tips.py)."
        return tip
    saved = {cap: sum(x["actual"] - x["replays"][cap][0] for x in rows if cap in x["replays"]) for cap in CAPS}
    best = max(saved.values())
    if best <= 0.01:
        peak = max(max(x["ctx"]) for x in rows)
        tip["why"] = (f"No main session's context grew past {_k(CAPS[0])} tokens (the largest reached {_k(peak)}): "
                      "compacting earlier would save nothing worth a change." if peak <= CAPS[0] else
                      "Compacting earlier would not have cost less here: the replay saves nothing.")
        return tip
    cap = max(c for c in CAPS if saved[c] >= NEAR_BEST * best)
    top = max(rows, key=lambda x: x["actual"] - x["replays"].get(cap, (x["actual"],))[0])
    a, r, ctx, steps = top["a"], top["r"], top["ctx"], top["steps"]
    usd, n, sim = top["replays"][cap]
    med = statistics.median(ctx)
    at = statistics.median(ctx[i - 1] for i in top["drops"]) if top["drops"] else None
    total = sum(x["actual"] for x in rows)
    per = top["actual"] * 1e6 / sum(ctx)   # what one token of context cost this session a step, on average
    claude = a["source"] == "transcripts"
    uncached = sum(s["in"] for s in steps) / max(1, sum(ctx))
    # a correlation, not a saving: how much slower a step answered above the cap than below it here
    lat = [(c, s["lat"]) for c, s in zip(ctx, steps) if s["lat"] is not None and 0 < s["lat"] < 600]
    above, below = [d for c, d in lat if c > cap], [d for c, d in lat if c <= cap]
    slower = statistics.median(above) - statistics.median(below) if len(above) >= 10 and len(below) >= 10 else None
    x, act = _series(ctx)
    tiers = collections.Counter(s["src"] for x in rows for s in x["steps"])
    tip.update(ok=True, cap=cap, agent=a["label"], **{"from": _from(tiers)},
               slower=round(slower, 1) if slower is not None and slower > 0 else None,
               title=f"{'Compact' if claude else 'Trim the history it sends'} at about {_k(cap)} tokens"
               + (f", not at {_k(at)}" if at else ""),
               line=(f"Every step sends the whole context again. {a['label']}'s median step carried {_k(med)} tokens "
                     f"of it: {_money(statistics.median(_input_usd(s, r) for s in steps))} before it did anything."),
               saving={"usd": round(saved[cap], 2), "pct": round(100 * saved[cap] / total) if total else 0,
                       "minutes": None},
               caps=[{"cap": c, "usd": round(saved[c], 2), "compactions": sum(x["replays"][c][1] for x in rows
                                                                                if c in x["replays"])}
                     for c in CAPS if any(c in x["replays"] for x in rows)],
               chart={"x": x, "actual": act, "replay": _series(sim)[1], "n": len(ctx), "cap": cap,
                      "marks": [[i, ctx[i - 1]] for i in top["drops"]], "read": round(per, 4)},
               math=[f"{a['label']} ({top['model']}): {len(ctx):,} steps; its context was {_k(med)} tokens at the "
                     f"median and {_k(max(ctx))} at most; it compacted {len(top['drops'])} "
                     f"time{'s' * (len(top['drops']) != 1)}"
                     + (f", at a median {_k(at)}, down to {_k(top['post'])}." if at else "."),
                     f"Its input side as it ran (context read from cache, written to it, or sent uncached): "
                     f"{_money(top['actual'])}, {_money(per)} per million tokens of context a step on average (the "
                     "chart's right axis).",
                     f"Replayed on the same growth, compacting whenever it passed {_k(cap)}: {n} compactions, each down "
                     f"to {_k(top['post'])}, one summary call ({_k(SUMMARY)} output tokens at ${r['output']}/M plus a "
                     "re-read) and a cache write of what is left. Every other step keeps its real cache behaviour (a "
                     f"rebuild after idle time, or a call with no cache, re-pays its whole replayed context): "
                     f"{_money(usd)}.",
                     f"Would have saved: {_money(top['actual'])} - {_money(usd)} = {_about(top['actual'] - usd)}; "
                     f"across the {len(rows)} main session{'s' * (len(rows) != 1)} of {MIN_STEPS}+ steps, "
                     f"{_about(saved[cap])} of {_money(total)}.",
                     f"{_k(cap)} is the largest compaction point that keeps {round(100 * NEAR_BEST)}% of the best "
                     "saving tried: compacting more often saves a little more and loses more detail.",
                     f"Token counts of the {sum(tiers.values()):,} steps these figures rest on: "
                     + " and ".join(f"{tiers[k]:,} from {FROM[k]}" for k in ("signed", "transcripts", "codex")
                                       if tiers[k])
                     + ".",
                     "An estimate: not counted is work redone when a summary drops a detail. Time isn't counted either"
                     + (f": above {_k(cap)} a step answered a median {slower:.1f} s slower here, a correlation, not a "
                        "measured saving." if slower is not None and slower > 0 else ".")]
               + ([f"No price for {', '.join(sorted(unpriced))}: those sessions are left out."] if unpriced else []),
               fix={"text": f"Run /compact with a one-line focus at each task boundary (a PR merged, a release tagged), "
                            f"and at about {_k(cap)} tokens; start a new session for unrelated work.",
                    "copy": "/compact keep the open task, its files and the decisions made"} if claude else
               {"text": (f"Most of what this agent sends ({round(100 * uncached)}%) goes uncached: mark the stable "
                         "start of each request for prompt caching first, which cuts more than compaction. "
                         if uncached > REBUILT else "")
                + f"Trim or summarise the history it sends once it passes about {_k(cap)} tokens (its framework's "
                  "compaction or memory setting).", "copy": None})
    return tip


def cache_tip(agents, calls, held=(), asked=()):
    """Tip 2: steps that wrote their whole context again because the wait before them outlived the prompt cache, and
    what bounded polls would have cost instead. A wait runs from one request's start to the next's: a cache entry lives
    from the start of the request that last read or wrote it. `held`: the calls held for a person nobody answered (they
    could fail at once), `asked`: the ones a person answered (a wait for a person, as idle time is)."""
    tip = {"id": "cache", "ok": False}
    waits, bins, unknown, unpriced, lives, kinds = [], collections.Counter(), 0, set(), collections.defaultdict(set), set()
    edges = ((240, "under 4 min"), (300, "4 to 5 min"), (360, "5 to 6 min"), (600, "6 to 10 min"), (math.inf, "over 10 min"))
    for a in agents:
        known = sum(s["w1h"] for s in a["steps"]), sum(s["w5"] for s in a["steps"])
        default = LIFE["1h"] if known[0] > known[1] else LIFE["5m"] if known[1] else None
        if default:   # a cache lifetime only a transcript records
            lives[a["kind"]].add(default)
            kinds.add("transcripts")
        for p, s in zip(a["steps"], a["steps"][1:]):
            ctx = _ctx(s)
            if ctx < MIN_CTX or ctx < DROP * _ctx(p):   # under half the last step's: a compaction rewrote it, no wait
                continue
            life = LIFE["1h"] if s["w1h"] > s["w5"] else LIFE["5m"] if s["w5"] else default
            if life is None:
                unknown += 1
                continue
            gap, rebuilt = _start(s) - _start(p), _writes(s) >= REBUILT * ctx
            if life == LIFE["5m"] and a["kind"] == "subagent":   # the bins are subagent steps, as they say
                label = next(lbl for edge, lbl in edges if gap < edge)
                bins[label, 0] += 1
                bins[label, 1] += rebuilt
            if gap <= life or not rebuilt:
                continue
            r = _RATES.rate(s["model"])
            if r is None:
                unpriced.add(str(s["model"]))
                continue
            done = [c for c in (calls.get(i) for i in p["calls"]) if c and c["t1"] is not None]
            c = max(done, key=lambda c: c["t1"] - c["t0"], default=None)
            person = c is not None and (c["tool"] in PERSON or c["id"] in asked)
            # blocked on the call: it took most of the wait, and the next request went as soon as it returned
            blocked = c is not None and not person and c["t1"] - c["t0"] >= gap / 2 and _start(s) - c["t1"] <= MARGIN
            now = _write_usd(s, r)
            # with the cache kept the step still writes what it added since the last one, at its own write rate
            grew = min(_writes(s), max(0, ctx - _ctx(p)))
            kept = ((ctx - grew) * r["cache_read"] + grew * now * 1e6 / max(1, _writes(s))) / 1e6
            polls = 0 if blocked and c["id"] in held else math.ceil(gap / (life - MARGIN)) - 1   # a hold could fail at once
            alt = polls * ((ctx - grew) * r["cache_read"] + POLL_OUT * r["output"]) / 1e6 + kept   # polls before it grew
            fix = blocked and alt < now
            kinds.add(s["src"])
            waits.append({"t": _start(p), "s": round(gap), "usd": round(now, 4), "alt": round(alt, 4),
                          "tokens": _writes(s), "src": s["src"], "agent": a["label"], "kind": a["kind"], "life": life,
                          "fix": fix,
                          "cause": ("a call held for a person" if c["id"] in held else c["family"]) if fix else
                          "idle: waiting for a person" if a["kind"] == "main" or person else
                          "idle: resumed after it handed back"})
    tip["bins"] = [{"label": lbl, "n": bins[lbl, 0], "rebuilt": bins[lbl, 1]} for _, lbl in edges if bins[lbl, 0]]
    noprice = [f"No price for {', '.join(sorted(unpriced))}: their rebuilds are left out."] if unpriced else []
    if not waits:
        tip["why"] = noprice[0] if noprice else \
            "No step records how long its cache lasts: the tip reads that from Claude Code's transcripts (each write " \
            "says 5 minutes or 1 hour); Codex's session files name no lifetime either (OpenAI writes last 30 minutes " \
            "or 12 hours, and a session record doesn't say which)." \
            if unknown and not tip["bins"] and any(a["source"] == "codex" for a in agents) else \
            "No step records how long its cache lasts: the tip reads that from Claude Code's transcripts (each write " \
            "says 5 minutes or 1 hour)." if unknown and not tip["bins"] else \
            "No wait outlived the prompt cache: no step had to write its whole context again."
        return tip
    fix = [w for w in waits if w["fix"]]
    causes = collections.defaultdict(lambda: [0, 0, 0.0, 0.0])
    for w in fix:
        k = causes[w["cause"]]
        k[0] += 1
        k[1] += w["s"]
        k[2] += w["usd"]
        k[3] += w["alt"]
    now, alt = sum(w["usd"] for w in fix), sum(w["alt"] for w in fix)
    short = min({w["life"] for w in fix} or {LIFE["5m"]})
    sub = [w for w in fix if w["kind"] == "subagent"]
    big = max(fix, key=lambda w: w["usd"], default=None)
    idle = len(waits) - len(fix)
    # what the writes showed, never a guess: "5 min in subagents, 1 h in main sessions"
    seen = ", ".join(f"{' or '.join(_dur(x) for x in sorted(lives[k]))} in {w}" for k, w in
                     (("subagent", "subagents"), ("main", "main sessions")) if lives[k])
    tip.update(ok=True, **{"from": _from(kinds)},
               title=(f"Keep each blocking call under {_dur(short - MARGIN, down=True)}"
                      + (" in a subagent" if sub and len(sub) == len(fix) else "")) if fix else
               "Every cache rebuild here followed idle time, not a blocking call",
               line=(f"{len(fix)} wait{'s' * (len(fix) != 1)} outlived the prompt cache while the agent was blocked on a "
                     f"call, and the next step wrote its whole context again: {_money(now)}." if fix else
                     f"{idle} step{'s' * (idle != 1)} wrote the whole context again after the agent sat idle past "
                     "its cache's lifetime: nothing a poll would have kept."),
               saving={"usd": round(now - alt, 2), "minutes": 0},   # a held call's waiting time is tip 3's
               waits=sorted(waits, key=lambda w: -w["usd"])[:500],
               causes=[{"cause": k, "n": v[0], "s": v[1], "usd": round(v[2], 2), "alt": round(v[3], 2)}
                       for k, v in sorted(causes.items(), key=lambda kv: -kv[1][2])],
               window=[min(w["t"] for w in waits), max(w["t"] + w["s"] for w in waits)],
               math=[f"Each cache write records how long it lasts (ephemeral_5m or ephemeral_1h); here the cache lasted "
                     f"{seen}. It counts from the start of the request that last read or wrote the entry, so each wait "
                     "runs from one request's start to the next's.",
                     "A step that wrote at least half its context to cache after a wait longer than that rebuilt it: "
                     f"{len(waits)} did, {len(fix)} while blocked on a call, {idle} after sitting idle (a person "
                     "away or answering, a subagent resumed later), which no poll would have kept."]
               + ([f"The largest: {big['agent']} waited {_dur(big['s'])}, then wrote "
                   f"{_k(big['tokens'])} tokens to cache: {_money(big['usd'])}.",
                   f"Polling instead, each wait split into calls of at most {_dur(short - MARGIN, down=True)}: every extra poll "
                   f"re-reads the context (a cache read) and writes about {POLL_OUT} output tokens, and the step after "
                   "still writes what it added; a held call nobody answered could fail at once and wait not at all "
                   "(its waiting time is counted in tip 3).",
                   f"Would have saved: {_money(now)} - {_money(alt)} = {_about(now - alt)}, an estimate."] if fix else [])
               + (["Steps without a recorded cache lifetime (signed records and Codex's session files hold none) are "
                   f"left out: {unknown}."] if unknown else []) + noprice,
               fix={"text": "Add a line to the agent's instructions (AGENTS.md or CLAUDE.md):",
                    "copy": f"- Keep each blocking call under {_dur(short - MARGIN, down=True)}: the prompt cache here lasted "
                            f"{seen}, counted from the start of the request that last read or wrote it, and the step "
                            "after it expires re-pays the whole context. Poll in bounded loops "
                            "(`for i in $(seq 1 25); do <check> && break; sleep 10; done`), or run a long wait in the "
                            "background and act on its notification."} if fix else None)
    return tip


def holds_tip(holds, calls, signed):
    """Tip 3: calls held for a person that nobody answered, where they ran and how long they blocked the agent."""
    tip = {"id": "holds", "ok": False}
    if not signed:
        tip["why"] = "No signed records in this viewer yet: holds come only from the signer's records."
        return tip
    if not holds:
        tip["why"] = "No call was held for a person in this window: nothing waited for an answer."
        return tip
    # a Claude Code run's records decide a subagent's calls under the session's run: where a hold ran is the
    # transcript's word when one holds its call (a subagent's file), else the record's agent
    holds = [{**h, "sub": "/" in calls[h["id"]]["agent"] if h["id"] in calls else h["sub"]} for h in holds]
    open_ = [h for h in holds if h["answered"] is None]
    waited = {h["id"]: calls[h["id"]]["t1"] - calls[h["id"]]["t0"] for h in holds
              if h["id"] in calls and calls[h["id"]]["t1"] is not None}
    where = []
    for name, sub in (("main session", False), ("subagents", True)):
        hs = [h for h in holds if h["sub"] == sub]
        if hs:
            where.append({"where": name, "answered": sum(h["answered"] is not None for h in hs),
                          "open": sum(h["answered"] is None for h in hs),
                          "blocked_s": round(sum(waited.get(h["id"], 0) for h in hs if h["answered"] is None)),
                          "joined": sum(h["id"] in waited for h in hs)})
    rules = collections.Counter(x["id"] for h in open_ for x in h["rules"])
    words = {x["id"]: x for h in open_ for x in h["rules"]}
    answered = [h["answered"] - h["t"] for h in holds if h["answered"] is not None and not h["sub"]]
    blocked = sum(waited.get(h["id"], 0) for h in open_)
    sub_open = sum(h["sub"] for h in open_)
    top = rules.most_common(1)[0][0] if rules else None
    tip.update(ok=True, **{"from": _from({"signed"} | ({"transcripts"} if waited else set()))},
               title=(f"{len(open_)} held call{'s' * (len(open_) != 1)} nobody answered"
                      + (f", {sub_open} of them in {'a subagent' if sub_open == 1 else 'subagents'}" if sub_open else ""))
               if open_ else "Every held call was answered",
               line=(f"Tracekit held {len(holds)} call{'s' * (len(holds) != 1)} for a person; {len(open_)} never got an "
                     "answer" + (f" and blocked the agent for {_dur(blocked)} in all." if waited else
                                 ", and the agent went on without them.") if open_ else
                     f"Tracekit held {len(holds)} call{'s' * (len(holds) != 1)} for a person and each was answered."),
               saving={"usd": None, "minutes": round(blocked / 60) if waited else None},
               where=where,
               rules=[{"id": i, "n": n, "reason": words[i].get("reason") or "", "remedy": words[i].get("remedy") or ""}
                      for i, n in rules.most_common(6)],
               math=[f"Held calls: {len(holds)} signed decisions `ask` in the window, the agent's retry of a held call "
                     f"counted with it, as the run review counts them; {len(holds) - len(open_)} answered (a signed "
                     f"approval or rejection), {len(open_)} never."]
               + ([f"In the main session a person answered in a median {_dur(statistics.median(answered))} "
                   f"({len(answered)} answered)."] if answered else [])
               + [f"Time blocked: each held call's tool_use to its tool_result in the transcript, joined by tool_use_id: "
                  f"{len(waited)} of {len(holds)} joined; {_dur(blocked)} on the ones nobody answered."
                  if waited else "Time blocked: no transcript holds these calls, so how long each one waited isn't known.",
                  "Where each ran: the transcript that holds its call (a subagent's file), else the record's agent; a "
                  "Claude Code run's records decide a subagent's calls under the session's run."],
               fix={"text": "A held call's hook waits for an answer only while TRACEKIT_APPROVAL_WAIT is set. Where "
                            "nobody is there to answer, remove it from the env block of the Claude Code settings that "
                            "set it: ~/.claude/settings.json ($CLAUDE_CONFIG_DIR/settings.json when that is set), or the "
                            "project's .claude/settings.json or .claude/settings.local.json; the command below edits "
                            "~/.claude/settings.json (with jq). Unset it too in the shell that starts the agent, then restart the agent: "
                            "a running session keeps the value it started with. Answer the rest from APPROVALS.",
                    # written back through the path: a symlinked settings.json stays a link, and the file its mode
                    "copy": "jq 'del(.env.TRACEKIT_APPROVAL_WAIT)' ~/.claude/settings.json > ~/.claude/settings.json.new "
                            "&& cat ~/.claude/settings.json.new > ~/.claude/settings.json && rm "
                            "~/.claude/settings.json.new"} if blocked > 60 else
               {"text": (f"{top} held {rules[top]} of them" + (f": {words[top]['remedy']}" if words[top].get("remedy")
                                                               else f" ({words[top].get('reason') or 'its rule'}).")
                         + " See each one waiting, with the commands that answer it:") if top else
                "See the calls waiting, with the commands that answer them:", "copy": "tracekit approvals list"}
               if open_ else None)
    return tip


def _counts(s):
    return s["in"], s["out"], s["cr"], s["w"]


def _join(signed, agents, named):
    """Count each signed step Claude Code's transcripts also hold once, at its signed counts in the transcript
    message's place (_signed), and drop it from `signed`. -> ({runs, steps} joined, steps refused). In order, each pass
    over the steps no earlier one took:
    1. by its exchange id, the message id the transcript tailer signs a turn under, only from a claude-code run whose
       records name a tool call of that message's session (`named`: run -> the tool_use ids its records name, as the
       hook's decisions do) and signed from the message's first line to MATCH_S after its last: any run can sign any
       message id, with any counts;
    2. by a tool_use id the message shares, only from an LLM gateway (`gw`), signed within MATCH_S of it;
    3. by the same token counts within MATCH_S, taking up one message no other step of this pass matched (the gateway
       signs each exchange under an id of its own, and a message without tool calls has no tool_use id), compared with
       the counts passes 1 and 2 signed.
    In pass 1 a turn takes its records' counts only when they all agree; when they don't, it takes none of them and
    each is refused: a record can push a turn back to the counts it had, never put its own over another's. A gateway's
    record, signed off the wire, never counts for nothing: in pass 2 its counts are kept over the tailer's (and over
    the transcript's), and one that joins no message in its window, or disagrees with the first that joined it, counts
    on its own. A step refused counts for nothing: the transcript's counts stand."""
    where = {s["id"]: (s, k.split("/")[0]) for k, a in agents.items() for s in a["steps"]}
    by_call = {c: s for a in agents.values() for s in a["steps"] for c in s["calls"]}
    calls_of = collections.defaultdict(set)   # a transcript session -> the tool_use ids of its messages
    for k, a in agents.items():
        for s in a["steps"]:
            calls_of[k.split("/")[0]].update(s["calls"])
    ids = {c for a in signed.values() for s in a["steps"] for c in s["calls"]}
    taken = collections.defaultdict(dict)   # signed run's key -> {its step's index: the message, or None (refused)}

    def settle(found, gw=False):
        """[(transcript message, run key, step index, signed step)] a pass joined: each message at its records'
        counts when they all agree, else at none of them; a gateway's (`gw`) at its first record's, joined by those
        that agree with it, while one that doesn't counts on its own."""
        turns = collections.defaultdict(list)
        for t, k, i, s in found:
            turns[id(t)].append((t, k, i, s))
        for group in turns.values():
            t, first = group[0][0], group[0][3]
            agree = all(_counts(s) == _counts(first) for *_, s in group)
            for _, k, i, s in group:
                if not gw:
                    taken[k][i] = t if agree else None
                elif _counts(s) == _counts(first):
                    taken[k][i] = t
            if agree or gw:
                _signed(t, first)
    found = []
    for k, a in signed.items():
        for i, s in enumerate(a["steps"]):
            if s["id"] in where and not s["gw"]:   # a gateway's id is its own: a transcript line can't claim it
                t, session = where[s["id"]]
                if a.get("name") == "claude-code" and named[k.split("/")[0]] & calls_of[session] and \
                        t["t"] <= s["t"] <= t["t1"] + MATCH_S:
                    found.append((t, k, i, s))
                else:
                    taken[k][i] = None
    settle(found)
    found = []
    for k, a in signed.items():
        for i, s in enumerate(a["steps"]):
            t = next((by_call[c] for c in s["calls"] if c in by_call), None)
            if i not in taken[k] and t is not None:
                if not s["gw"]:
                    taken[k][i] = None
                elif t["t"] - MATCH_S <= s["t"] <= t["t1"] + MATCH_S:   # else the gateway's counts on their own
                    found.append((t, k, i, s))
    settle(found, gw=True)
    pool = collections.defaultdict(list)   # token counts -> the transcript messages pass 3 may still take
    for a in agents.values():
        for s in a["steps"]:
            if not ids.intersection(s["calls"]):
                pool[s["in"], s["out"], s["cr"], _writes(s)].append(s)
    for k, a in signed.items():
        for i, s in enumerate(a["steps"]):
            left = pool.get(_counts(s), []) if i not in taken[k] else []
            j = next((j for j, x in enumerate(left) if abs(x["t"] - s["t"]) <= MATCH_S), None)
            if j is not None:
                taken[k][i] = left.pop(j)
                taken[k][i]["src"] = "signed"   # the same counts: the transcript's split of its writes stands
    refused = 0
    for k, x in taken.items():
        signed[k]["steps"] = [s for i, s in enumerate(signed[k]["steps"]) if i not in x]
        refused += sum(t is None for t in x.values())
    joined = {k: x for k, x in taken.items() if any(t is not None for t in x.values())}
    return {"runs": len(joined), "steps": sum(t is not None for x in joined.values() for t in x.values())}, refused


def _signed(t, s):
    """Transcript step t at signed step s's token counts, its `src` signed. The transcript's split of the cache writes by
    lifetime, which no signed record holds, is kept while it adds up to the signed writes."""
    if _writes(t) != s["w"]:
        t["w5"], t["w1h"], t["w"] = 0, 0, s["w"]
    t.update(src="signed", **{k: s[k] for k in ("in", "out", "cr")})


def _same(signed, agents):
    """{signed run's key: the indexes of its steps Codex's session files also hold}, step by step, a step of a Codex run
    taking up one step of a session file (and that session step's `src` becoming `signed`, _signed) no other took: first
    the step of the same response id with identical token counts, in any session and at any time (the hook signs a
    response under its response id, late, in a run of its own), then, as _join's pass 3 does (a Codex run's records name
    no call ids), the step of its own session (the run's key is the session file's session_meta id) with the same
    counts within MATCH_S. A run of another agent joins none of it, and a step with no equal one counts on its own."""
    held, taken, by_id = collections.defaultdict(set), set(), {}
    for a in agents.values():
        for t in a["steps"]:
            if t["id"] is not None:
                by_id.setdefault(t["id"], []).append(t)
    codex = [(k, a, agents.get(k.split("/")[0])) for k, a in signed.items() if a.get("name") == "codex"]
    for by_response in (True, False):
        for k, a, own in codex:
            for i, s in enumerate(a["steps"]):
                if i in held.get(k, ()):
                    continue
                pool = by_id.get(s["id"], ()) if by_response else own["steps"] if own is not None else ()
                t = next((t for t in pool if id(t) not in taken and _counts(t) == _counts(s) and
                          (by_response or abs(t["t"] - s["t"]) <= MATCH_S)), None)
                if t is not None:
                    held[k].add(i)
                    taken.add(id(t))
                    _signed(t, s)
    return dict(held)


def _costs(agents):
    """{tool_use id: USD} of the transcripts' `agents`: each step's cost (its input side and its output, at list
    price), shared by the calls it made. A model without a price costs nothing here."""
    out = {}
    for a in agents.values():
        for s in a["steps"]:
            r = _RATES.rate(s["model"])
            if r and s["calls"]:
                usd = _input_usd(s, r) + s["out"] * r["output"] / 1e6
                out.update(dict.fromkeys(s["calls"], usd / len(s["calls"])))
    return out


def lessons_part(rows, agents, calls, folder, now, since, known=None):
    """The LESSONS part (lessons.page) of rows and the transcripts' agents and calls, each project named by the
    folder its sessions ran in; `known`: the store's run ids, when read."""
    last = {c["project"]: c["cwd"] for c in calls.values() if c.get("cwd")}   # each project's last call's folder
    cwds = {p: _shown(cwd) for p, cwd in last.items()}   # _shown reads the filesystem: once a project, not a call
    return lessons.page(rows, calls, folder, _costs(agents), now, since, cwds, known)


def build(rows, root=None, now=None, since=None, folder=None, known=None, codex=None, cache=None):
    """The TIPS page's data: what was read (`sources`), the window (from `since`, by default WINDOW_S before `now`), the
    price table's date, the lessons (lessons_part; their folder `folder`, None outside the dev store) and the three
    tips. A signed step the transcripts also hold counts once, at its signed counts in the transcript's place
    (`sources.signed.also`); one _join refused counts for nothing (`sources.signed.refused`). The signed records are
    the viewer's live view, its newest rows, so they may span less than the window:
    `sources.signed.span`. Codex CLI's session files are read from `codex` (~/.codex/sessions) when that folder
    exists. `cache`: the transcripts' (read_transcripts)."""
    now = time.time() if now is None else now
    since = now - WINDOW_S if since is None else since
    rows = [r for r in rows if r and not r.get("signer")]
    signed = signed_steps(rows, since)
    agents, calls, files, unreadable = read_transcripts(root, since, cache) if root and os.path.isdir(root) else \
        ({}, {}, 0, [])
    codex_agents, codex_files, codex_bad = read_codex_sessions(codex, since)
    part = lessons_part([r for r in rows if (r.get("ts") or 0) >= since], agents, calls, folder, now, since, known)
    named = collections.defaultdict(set)
    for r in rows:
        v = r.get("v2") or {}
        named[r.get("session_id")].update(i for i in (v.get("tool_use_id"), *(v.get("tool_ids") or ())) if
                                          isinstance(i, str))
    also, refused = _join(signed, agents, named)
    # an exchange id no transcript holds, signed by more than one run (a subagent transcript a resumed session copied)
    # counts once when its counts agree; when they don't, a gateway's records count (a run can't hide what a gateway
    # signed by signing its ids) and the others are refused, and without one none counts
    same = collections.defaultdict(list)
    for a in signed.values():
        for s in a["steps"]:
            if s["id"] is not None:
                same[s["id"]].append(s)
    drop = set()
    for group in same.values():
        first = next((s for s in group if s["gw"]), group[0])
        agree = all(_counts(s) == _counts(first) for s in group)
        for s in group:
            if s is not first and (_counts(s) == _counts(first) or not s["gw"]):
                drop.add(id(s))
                refused += _counts(s) != _counts(first)
        if not agree and not first["gw"]:
            drop.add(id(first))
            refused += 1
    for a in signed.values():
        a["steps"] = [s for s in a["steps"] if id(s) not in drop]
    cx = _same(signed, codex_agents)   # a signed Codex run its sessions also hold counts once, in the session's place
    for k, idx in cx.items():
        signed[k]["steps"] = [s for i, s in enumerate(signed[k]["steps"]) if i not in idx]
    also["runs"], also["steps"] = also["runs"] + len(cx), also["steps"] + sum(map(len, cx.values()))
    signed = {k: a for k, a in signed.items() if a["steps"]}
    times = [r["ts"] for r in rows if r.get("tk_seq") is not None and (r.get("ts") or 0) >= since]
    holds = held_calls(rows, since)
    every = list(signed.values()) + list(agents.values()) + list(codex_agents.values())
    return {"window": [since, now], "prices": PRICES["as_of"],
            "root": _shown(root) if root and os.path.isdir(root) else None,
            "codex_root": _shown(codex) if codex and os.path.isdir(codex) else None,
            "sources": {"signed": {"agents": len(signed), "steps": sum(len(a["steps"]) for a in signed.values()),
                                   "also": also, "refused": refused, "records": len(times),
                                   "span": [min(times), max(times)] if times else None,
                                   "holds": len(holds)},
                        "transcripts": {"files": files, "agents": len(agents), "unreadable": len(unreadable),
                                        "steps": sum(len(a["steps"]) for a in agents.values())},
                        "codex": {"files": codex_files, "agents": len(codex_agents), "unreadable": len(codex_bad),
                                  "steps": sum(len(a["steps"]) for a in codex_agents.values())}},
            "lessons": part,
            "tips": [context_tip(every), cache_tip(every, calls, {h["id"] for h in holds if h["answered"] is None},
                                                   {h["id"] for h in holds if h["answered"] is not None}),
                     holds_tip(holds, calls, bool(rows))]}


class Page:
    """/api/tips' answer: build() over `rows()` (the viewer's rows) and the transcripts under `root`, worked out again
    at most once every `ttl` seconds unless asked `fresh` (READ AGAIN), one request at a time (a week of transcripts
    takes seconds to read the first time; after that only what they gained is, `transcripts`)."""

    def __init__(self, rows, root, ttl=60, folder=None, known=None, codex=None):
        self.rows, self.root, self.ttl, self.folder, self.known, self.codex = rows, root, ttl, folder, known, codex
        self.lock, self.at, self.body, self.transcripts = threading.Lock(), 0.0, None, Transcripts()

    def __call__(self, fresh=False):
        with self.lock:
            if fresh or self.body is None or time.monotonic() - self.at > self.ttl:
                self.body = json.dumps(build(self.rows(), self.root, folder=self.folder,
                                             known=self.known() if self.known else None, codex=self.codex,
                                             cache=self.transcripts),
                                       ensure_ascii=False)
                self.at = time.monotonic()
            return self.body


def signed_rows(cfg, since, say=None, content=None, known=None):
    """(rows, failed): tracekit view's rows of the client runs in the store of config `cfg` with a record at or after
    `since`, each run checked with the verifier first, as the viewer checks it; `failed`: the runs that didn't verify,
    which give no rows. Before any run is placed in time, every record of the store is checked against the signer's
    newest checkpoint, as tracekit report checks it (report._check_store): a run holding an edited record, or every
    client run when the store fails that check, counts in `failed`. A run is then placed by its last record the
    checkpoint covers, as report places it, and one with no record covered yet is always checked, so an edited time
    can't move a run out of the window unseen. `say(text)`: told how many runs are checked before the checks.
    `content(run_id, records)`: the kept content of the records the viewer reads it for (view.wanted;
    view.dev_content_source, one signed content.accessed record per run and CHUNK records), which the rows then carry:
    what lessons read. `known`: a set given the store's run ids."""
    import bisect
    import tempfile

    from . import view
    from .format import checkpoint
    from .report import _check_store
    from .signer.pipeline import SIGNER_RUN
    from .why.core import ts_seconds
    from .why.signed import EvidenceAlert

    def recent(run):
        # placed by its last record the checkpoint covers, as tracekit report places it: the check below found that
        # record intact and in the checkpoint's root, so its time is signed. A record past the checkpoint isn't in the
        # root, so an edit that rewrites its hash too goes unseen: its time places nothing. A run with no record the
        # checkpoint covers is always checked, and fails there as not covered yet.
        placed = bisect.bisect_left(run["seqs"], size)
        if not placed:
            return True
        last = run["seqs"][placed - 1]
        try:
            return ts_seconds(next(r.iter_range(last, last + 1))["event"]["ts"]) >= since
        except (KeyError, TypeError, ValueError):   # a time it can't read: checked, and fails there if it must
            return True
    vkeys, _ = view.store_trust(cfg)
    tr = view.Translator(view.policy_reasons([], os.path.join(cfg["data_dir"], "policies")))
    rows, failed, kept, reads = [], 0, 0, 0
    with tempfile.TemporaryDirectory(prefix="tk-tips-") as tmp:
        trust = view.write_trust(os.path.join(tmp, "trust.json"), vkeys)
        r = view.reader(cfg)
        try:
            note = r.checkpoint_latest()
            if note and note[0] > r.tree.size:   # a checkpoint written while it opened: read again, as report does
                r.close()
                r = view.reader(cfg)
            problem, edited, size = None, {}, 0
            if note:   # with no checkpoint yet nothing is checked, and no run is placed
                try:
                    _, size, root, _ = checkpoint.open_note(note[1], vkeys)
                    problem, edited, _, _ = _check_store(r, size, root)
                except checkpoint.NoteError as e:
                    problem = f"its newest checkpoint doesn't verify against the log key it pins ({e})"
            bad = {k for k in r.runs if k in edited or problem and k[1] != SIGNER_RUN[1]}
            failed = len(bad)
            if say and problem:
                say(f"the store fails its check against the signer's checkpoint: {problem}; every run counts as one "
                    "that didn't verify")
            keys = [k for k, run in sorted(r.runs.items())
                    if note and k[1] != SIGNER_RUN[1] and k not in bad and recent(run)]
            if known is not None:
                known.update(k[1] for k in r.runs)
            if say and keys:
                say(f"checking {len(keys)} run{'s' * (len(keys) != 1)} with the verifier, as tracekit view does: a "
                    "busy week can take a minute")
            for key in keys:
                _, code, _, records = view.check(r, *key, note[1], trust)
                failed += bool(code)
                want = [x for x in records if view.wanted(x)] if content else []
                try:
                    tr.content.update({(key[1], s): c for s, c in content(key[1], want).items()} if want else {})
                except EvidenceAlert as x:   # the vault's content does not open its record: none of it is read
                    if say:
                        say(str(x))
                kept, reads = kept + len(want), reads + -(-len(want) // READ_CHUNK)
                rows += [x for rec in records for x in tr.feed(rec)]
        finally:
            r.close()
    if say and reads:   # each read is a signed record: said, so a person knows what reading the tips wrote
        say(f"read the kept content of {kept:,} records from the dev signer's vault: about {reads:,} signed "
            f"content.accessed records (one a run and {READ_CHUNK:,} records)")
    return rows, failed


NAMES = {"context": "CONTEXT", "cache": "CACHE", "holds": "HOLDS NOBODY ANSWERED"}   # the page's names of the tips


def _wrap(text, indent="  "):
    import textwrap
    return textwrap.fill(text, 100, initial_indent=indent, subsequent_indent=indent, break_on_hyphens=False,
                         break_long_words=False)


KINDS = {"lookup": "LOOKUP", "fix": "FIX", "told": "TOLD", "you": "YOURS"}   # the page's names of the lessons' kinds
EFFECT = {"lookup": "searched before opening it in", "fix": "failed so in", "told": "said it again in"}
RULES = {"one_session": "seen too few times", "shown": "past the 8 shown"}   # why one wasn't proposed, where its id says too little


def _n(n, word):
    return f"{n:,} {word}{'s' * (n != 1)}"


def effect_words(x):
    """A lesson in use's effect in plain words, as the page says it."""
    e = x["effect"]
    if not e["shown"]:
        return e["why"].rstrip(".")
    b, a = e["before"], e["after"]
    return (f"{EFFECT[x['kind']]} {a['hits']} of {_n(a['exposed'], 'session')} given it, instead of {b['hits']} of "
            f"{b['exposed']} before" + (": worse" if e["worse"] else "") + f" ({e['basis']})")


def lessons_text(L, days=7):
    """The LESSONS part of `tracekit tips` in plain words: each lesson waiting for the person's OK with its text, how
    often it was seen, its estimated saving and the command that approves it; each in use with its effect; why the
    others weren't proposed."""
    if not L.get("ok"):
        return ["LESSONS", _wrap(L.get("why") or "")]
    w, act, nope = L["waiting"], L["active"], L["not_proposed"]
    out = ["LESSONS · from signed records and Claude Code's transcripts (read-only)",
           _wrap(f"{len(w)} waiting for your OK, {len(act)} in use, {L['not_proposed_n']} not proposed. A lesson you "
                 f"approve is given to each Claude Code session of its project at its first prompt, within "
                 f"{L['budget']:,} bytes; {L['off']} turns that off.")]
    for x in w:
        sv = x["saving"]
        seen = (f"Typed by you in {_n(x['sessions'], 'session')}." if x["kind"] == "told" else
                f"Seen {_n(x['times'], 'time')} in {_n(x['sessions'], 'session')} on {_n(x['days'], 'day')}. Would "
                f"save about {_n(sv['calls'], 'call')}" + (f", {_money(sv['usd'])}" if sv.get("usd") else "")
                + (f" and {_dur(sv['seconds'])}" if sv.get("seconds") else "") + f" in {days} days, an estimate.")
        out += ["", f"WAITING · {KINDS[x['kind']]} · {x['id']} · {x['where']}" + (" · RISKY: read it twice" if
                                                                               x["risky"] else ""),
                x["name"], _wrap(x["text"]), _wrap(seen)] + [
            _wrap(f"Replaces {o['id']} ({o['name']}).") for o in x["supersedes"]] + [f"    {x['approve']}"]
    for x in act:
        out += ["", f"IN USE · {KINDS.get(x['kind'], x['kind'])} · {x['id']} · {x['where']}"
                    + (f" · approved {str(x['approved'])[:10]}" if x.get("approved") else ""), x["name"],
                _wrap(f"Given to {_n(x['effect']['given'], 'session')} (signed). Effect: {effect_words(x)}."
                      + ("" if x["signed"]["state"] == "signed" else " " + x["signed"]["why"])),
                f"    {x['retire']}"]
    for x in L.get("earlier") or ():
        if x["status"] == "retired" and x["retired_because"]:
            out += ["", f"RETIRED · {KINDS.get(x['kind'], x['kind'])} · {x['id']} · {x['where']}", x["name"],
                    _wrap(x["retired_because"]["why"])]
    if nope:
        out += ["", "NOT PROPOSED · " + ", ".join(f"{n} {RULES.get(r, r.replace('_', ' '))}" for r, n in L["not_proposed_by"].items())] + [_wrap(f"- {x['id']} {x['name']}: {x['why']}") for x in nope[:10]] + (
            [_wrap(f"and {L['not_proposed_n'] - 10} more (--json lists the first 40)")] if L["not_proposed_n"] > 10 else [])
    return out


def text(t, store, failed=0, root=None):
    """`tracekit tips` in plain words: what it read from `store` (its name) and the transcripts (looked for in `root`),
    then the lessons (lessons_text), then each tip's title, evidence, estimated saving and fix, or why it has none; one
    line when nothing was read."""
    s, tr, cx = t["sources"]["signed"], t["sources"]["transcripts"], t["sources"]["codex"]
    since = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t["window"][0]))
    read = f"{store}: {s['records']:,} signed records" + (
        f", {failed} run{'s' * (failed != 1)} left out: {'they' if failed != 1 else 'it'} didn't verify (tracekit view "
        "shows why)" if failed else "") + (
        f", {s['refused']:,} not taken for a transcript's turn (another run's, or signed outside the turn's time: "
        "the transcript's counts stand)" if s.get("refused") else "") + (
        f"; Claude Code's transcripts in {t['root']}: {tr['files']:,} file{'s' * (tr['files'] != 1)}" if t["root"] else
        f"; no Claude Code transcripts in {_shown(root)}" if root else "") + (
        f"; Codex CLI's sessions in {t['codex_root']}: {cx['files']:,} file{'s' * (cx['files'] != 1)}, "
        f"{cx['steps']:,} step{'s' * (cx['steps'] != 1)}"
        + (f", {cx['unreadable']} unreadable" if cx["unreadable"] else "") if t["codex_root"] else "")
    if not (s["records"] or tr["steps"] or cx["steps"]):
        return _escaped(f"tracekit tips: read {read}, since {since}: nothing yet")
    out = [_wrap(f"Read {read}, read-only, since {since}. Dollars are Anthropic's and OpenAI's list prices of {t['prices']}: a "
                 "subscription bills none of them, but the same tokens fill its usage limit. An estimate, "
                 "operator-side, not evidence.", ""), ""]
    out += lessons_text(t["lessons"], max(1, round((t["window"][1] - t["window"][0]) / 86400)))
    for i, x in enumerate(t["tips"], 1):
        out += ["", f"TIP {i} · {NAMES[x['id']]}" + (f" · from {x['from']}" if x.get("from") else "")]
        if not x["ok"]:
            out.append(_wrap(x["why"]))
            continue
        sv = x["saving"]
        usd = None if sv["usd"] is None else _about(sv["usd"]) + (
            f" ({sv['pct']}% of these sessions' input side)" if sv.get("pct") else "")
        minutes = "not measured" if sv["minutes"] is None else f"about {_dur(sv['minutes'] * 60)}" if sv["minutes"] \
            else "none"
        out += [x["title"], _wrap(x["line"]),
                _wrap((f"Would have saved: {usd}, an estimate. " if usd else "") + f"Time: {minutes}.")]
        if x.get("fix"):
            out.append(_wrap("Fix: " + x["fix"]["text"]))
            if x["fix"]["copy"]:
                out.append("    " + x["fix"]["copy"])
    return "\n".join(_escaped(line) for line in "\n".join(out).split("\n"))   # a run's agent name is the agent's text


ACTIONS = ("approve", "retire", "restore", "add")   # a person's; TK-D012 denies the agent's own (as the first word)


def _here():
    """The working directory as the shell names it ($PWD, which Claude Code's project folder is named after) when it is
    this one, else its real path."""
    pwd = os.environ.get("PWD")
    try:
        return pwd if pwd and os.path.samefile(pwd, ".") else os.getcwd()
    except OSError:
        return os.getcwd()


def _running():
    """A client of the dev signer that runs now, or None while none does. Unlike a hook's client, tracekit tips never
    starts, stops or replaces a signer: reading the tips changes no process."""
    from .sdk import autospawn
    from .sdk.client import Client
    try:
        path, token = autospawn.address(autospawn.signer_dir(create=False))
    except (OSError, ValueError):
        return None
    return None if token is None and not os.path.exists(path) else Client(path, token=token)


def _vault(say):
    """The kept content source for lessons (view.dev_content_source, purpose `tracekit tips`) over the dev signer that
    runs now (_running). None, said, while none runs; a signer of another protocol is said by the source and read
    from not."""
    from . import view
    client = _running()
    if client is None:
        say("no dev signer runs here: lessons read the calls' arguments from its vault, so none is found (`tracekit "
            "up` starts it)")
        return None
    return view.dev_content_source("tracekit tips", connect=lambda: client, say=say, chunk=READ_CHUNK)


def _signer(client):
    """lessons.Folder's `sign`: a person's answer to a lesson as a signed observe (source lessons.PERSON: the action,
    the lesson's id and its text's sha256, never the text, plus `because` `RUN:SEQ` when retiring with `--because`)
    in one run for this command (agent `tracekit tips`), through `client`, which `sign.close()` closes. -> the
    record's run:run_seq, which the note keeps."""
    run = []

    def sign(action, lid, sha, because=None):
        run[:] = run or [client.run(agent="tracekit tips")]
        payload = {"action": action, "id": lid, "sha256": sha}
        if because is not None:
            payload["because"] = because
        out = run[0].observe(payload, lessons.PERSON, "trusted")
        return f"{run[0].run_id}:{out['run_seq']}"
    sign.close = lambda: run and run[0].close()
    return sign


def cited(data_dir, ref):
    """`retire --because RUN:SEQ`: the record of the dev store a person says disproved a lesson, checked before
    anything is signed: the run is in the store, verifies, and holds a record at SEQ. -> what that record is (its
    type, source and run's agent), said before it is signed; raises lessons.Refused otherwise."""
    import tempfile

    from . import parsers, view
    if not lessons.SIGNED.fullmatch(ref):
        raise lessons.Refused("because", f"{ref!r} is not RUN:SEQ (a run id and a record's seq, e.g. run-123:4)")
    run_id, seq = ref.rsplit(":", 1)
    cfg = {"data_dir": data_dir}
    try:
        vkeys, _ = view.store_trust(cfg)
    except (OSError, ValueError) as e:
        raise lessons.Refused("because", f"cannot verify {ref} in the signer's store: {e}") from e
    with tempfile.TemporaryDirectory(prefix="tk-because-") as tmp:
        trust = view.write_trust(os.path.join(tmp, "trust.json"), vkeys)
        r = view.reader(cfg)
        try:
            note = r.checkpoint_latest()
            key = next((k for k in sorted(r.runs) if k[1] == run_id), None)
            if key is None or note is None:
                raise lessons.Refused("because", f"run {run_id} was not found in the signer's store")
            _, code, _, records = view.check(r, *key, note[1], trust)
        finally:
            r.close()
    if code:
        raise lessons.Refused("because", f"run {run_id} did not verify (exit {code}): refused")
    events = [rec.get("event") or {} for rec in records]
    e = next((e for e in events if e.get("run_seq") == int(seq)), None)
    if e is None:
        raise lessons.Refused("because", f"run {run_id} has no verified record at seq {seq}")
    agent = next((parsers._get(x, "data", "agent", "name") for x in events if x.get("type") == "run.registered"), None)
    source = parsers._get(e, "data", "source")
    return _escaped(f"record {seq} of run {run_id}: {e.get('type')}" + (f" from {source}" if source else "")
                    + f", in a run of agent {agent or 'unnamed'}")


def _scan(folder, since, say):
    """The LESSONS part as `tracekit tips` works it out (the dev store's runs that verify, their kept content, Claude
    Code's transcripts): what approve and retire find a waiting lesson in."""
    from .audit import default_root
    known = set()
    rows, _ = signed_rows({"data_dir": os.path.dirname(folder.path)}, since, say, _vault(say), known)
    root = default_root()
    agents, calls, _, _ = read_transcripts(root, since) if os.path.isdir(root) else ({}, {}, 0, [])
    return lessons_part([r for r in rows if (r.get("ts") or 0) >= since], agents, calls, folder, time.time(), since,
                        known)


def act(argv, say):
    """`tracekit tips approve ID [ID ...] | retire ID | restore ID | add TEXT` on the dev data dir's lessons folder:
    -> exit code. Approve and retire find a waiting lesson in the records as `tracekit tips` reads them, so it is
    the one the person saw; nothing a proposal says is taken from anywhere else. Each answer is first a signed record
    on the dev signer that runs (_signer), which the note names: with none running, nothing is written."""
    import argparse
    import sys

    from .report import when
    from .signer.service import dev_data_dir
    ap = argparse.ArgumentParser(prog="tracekit tips", description="a person's answer to a lesson (docs/viewer.md"
                                 "#lessons); the agent's own is denied (TK-D012)")
    sub = ap.add_subparsers(dest="act", required=True)
    for name, text_ in (("approve", "give these waiting lessons to the next Claude Code sessions of their project"),
                        ("retire", "stop giving a lesson in use, or never propose a waiting one again"),
                        ("restore", "undo a retire")):
        p = sub.add_parser(name, help=text_)
        p.add_argument("ids", nargs="+" if name == "approve" else 1, metavar="ID")
        if name != "restore":
            p.add_argument("--since", type=when, default="7d", help="the window the lesson was found in (default: 7d)")
        if name == "retire":
            p.add_argument("--because", metavar="RUN:SEQ",
                           help="verified record (RUN:SEQ) in the signer's store that disproved this lesson")
    p = sub.add_parser("add", help="your own lesson, given to the project's sessions from now on")
    p.add_argument("text")
    p.add_argument("--name", help="one line: what it is about (default: its first line)")
    p.add_argument("--description", help="one line: when it applies")
    p.add_argument("--type", default="feedback", choices=lessons.TYPES)
    p.add_argument("--project", help="the project's folder (default: the current one)")
    a = ap.parse_args(argv)
    from .sdk.client import SignerUnavailable
    from .signer.rpc_schema import RPCError
    sign = None
    try:
        client = _running()
        if client is None:
            print("tracekit tips: no dev signer runs here: each answer to a lesson is a signed record, so start it "
                  "first (`tracekit up`)", file=sys.stderr)
            return 1
        sign = _signer(client)
        data_dir = dev_data_dir(create=False)
        folder = lessons.Folder(os.path.join(data_dir, "lessons"), sign=sign)
        because = a.because if a.act == "retire" else None
        if because:
            print(f"citing {cited(data_dir, because)}")
        if a.act == "add":
            lid, note = folder.add(lessons.project_of(os.path.abspath(a.project) if a.project else _here()), a.text,
                                   a.name, a.description, a.type)
            print(f"added {lid}: in use from the next session" + (f" ({note})" if note else ""))
            return 0
        if a.act == "restore":
            note = folder.restore(a.ids[0])
            print(f"restored {a.ids[0]}" + (f" ({note})" if note else ""))
            return 0
        if a.act == "retire" and folder.find(a.ids[0]):
            note = folder.retire(a.ids[0], because=because)
            print(f"retired {a.ids[0]}: no session is given it from now on"
                  + (f" (disproved by {because})" if because else "") + (f" ({note})" if note else ""))
            return 0
        L = _scan(folder, a.since, say)
        if not L.get("ok"):
            print(f"tracekit tips: {L.get('why')}", file=sys.stderr)
            return 1
        found = {x["id"]: x for x in L["not_proposed"] + L["waiting"]}
        code = 0
        for lid in a.ids:
            x = found.get(lid)
            if x is None or x.get("rule") not in (None, "shown"):
                print(f"tracekit tips: {lid}: " + (x["why"] if x else f"no lesson {lid} waits in this window (--since): "
                                                   "tracekit tips lists the ones that do"), file=sys.stderr)
                code = 1
                continue
            note = folder.approve(x) if a.act == "approve" else folder.retire(lid, x, because=because)
            print(f"{a.act}d {lid}: {x['name']}" + (" (given to the next sessions of " + x["where"] + ")" if
                                                     a.act == "approve" else " (never proposed again)")
                  + (f" ({note})" if note else ""))
        return code
    except (lessons.Refused, OSError, ValueError, SignerUnavailable, RPCError) as e:
        print(f"tracekit tips: {e}", file=sys.stderr)
        return 1
    finally:
        if sign:
            sign.close()


def for_agent(a):
    """`tracekit tips --for-agent`: the approved lessons of the project, from the lessons folder, each checked with
    the dev signer that runs as the hook checks it (lessons.verified); with none running, none is given."""
    import sys
    from .signer.service import dev_data_dir
    client = _running()
    if client is None:
        print("tracekit tips: no dev signer runs here: no lesson can be checked, so none is given", file=sys.stderr)
    try:
        folder = lessons.Folder(os.path.join(dev_data_dir(create=False), "lessons"))
        got = lessons.for_agent(os.path.abspath(a.project) if a.project else _here(), a.prompt, a.query, folder,
                                check=lambda notes: lessons.verified(client, notes) if client else set())
    except FileNotFoundError:   # no dev signer has run here: nothing approved
        print(lessons.NOT_YET)
        return 0
    except (lessons.Refused, OSError) as e:
        print(f"tracekit tips: {e}", file=sys.stderr)
        return 1
    print(json.dumps({k: got[k] for k in ("project", "commit", "budget", "bytes", "lessons", "left_out")}, indent=2)
          if a.json else got["block"] or lessons.NOT_YET)
    return 0


def main(argv=None):
    """`tracekit tips [--dev | --data-dir DIR] [--since 7d] [--json]`, `tracekit tips --for-agent [--project DIR]
    [--prompt TEXT | --query WORDS] [--json]` and a person's actions (act) (docs/viewer.md#tracekit-tips)."""
    import argparse
    import sys

    from .audit import codex_root, default_root
    from .report import when
    from .signer.service import dev_data_dir
    from .storage.base import StorageCorrupt, StorageUnavailable
    from . import view
    argv = list(sys.argv[1:] if argv is None else argv)
    say = lambda s: print(f"tracekit tips: {s}", file=sys.stderr, flush=True)   # noqa: E731
    if argv[:1] and argv[0] in ACTIONS:   # the first word only: TK-D012 reads it there
        return act(argv, say)
    ap = argparse.ArgumentParser(prog="tracekit tips", description="the TIPS page of tracekit view without the viewer: "
                                 "lessons your coding agents keep relearning, and what each step cost and how to cut "
                                 "it, from the dev signer's store and Claude Code's transcripts, read-only. No network, "
                                 "no model. A person answers a lesson with `tracekit tips approve|retire|restore ID` "
                                 "or adds one with `tracekit tips add TEXT`.")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's store and Claude Code's transcripts "
                                                      "(the default)")
    g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey): its store alone, as tracekit view "
                                      "--data-dir reads it")
    g.add_argument("--for-agent", action="store_true", help="the approved lessons a coding agent reads, as Claude "
                                                            "Code's hook gives them at a session's first prompt, from "
                                                            "the lessons folder alone")
    ap.add_argument("--since", type=when, default="7d", help="7d, 24h, 30m, or an ISO date or time, UTC unless it says "
                                                             "(default: 7d)")
    ap.add_argument("--json", action="store_true", help="print the tips as one JSON object, as the TIPS page reads them")
    ap.add_argument("--project", help="with --for-agent: the project's folder (default: the current one)")
    ap.add_argument("--prompt", help="with --for-agent: rank the lessons against this prompt")
    ap.add_argument("--query", help="with --for-agent: only the lessons that share a word with WORDS, best first")
    a = ap.parse_args(argv)
    if a.for_agent:
        return for_agent(a)
    if a.project or a.prompt or a.query:
        ap.error("--project, --prompt and --query go with --for-agent")
    now = time.time()
    if a.since >= now:
        ap.error("--since must be in the past")
    try:
        cfg = {"data_dir": os.path.abspath(a.data_dir) if a.data_dir else dev_data_dir(create=False)}
        known = set()
        rows, failed = signed_rows(cfg, a.since, say, None if a.data_dir else _vault(say), known)
    except (OSError, ValueError, StorageCorrupt, StorageUnavailable) as e:
        print(f"tracekit tips: {e}", file=sys.stderr)
        return 1
    root = None if a.data_dir else default_root()
    t = build(rows, root, now, a.since, None if a.data_dir else lessons.Folder(os.path.join(cfg["data_dir"], "lessons")),
              known, None if a.data_dir else codex_root())
    if a.json and failed:   # the text says it in its first line
        print(f"tracekit tips: {failed} run{'s' * (failed != 1)} left out: they didn't verify (tracekit view shows why)",
              file=sys.stderr)
    print(json.dumps(t, indent=2) if a.json else text(t, _shown(view.store_name(cfg)), failed, root))
    return 0
