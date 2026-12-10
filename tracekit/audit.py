"""tracekit audit: replay local coding-agent transcripts through the policy engine.

Read-only. Never starts a signer, never writes, never follows a symlink. A replay against today's policy, not a signed
record.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import math
import os
import pathlib
import shutil
import sqlite3
import stat
import sys
import time
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .agent_hooks import AGENT_NAMES, UnreadableCall, _blocked, tool as hook_tool
from .core import scrub
from .graph import _open_regular
from .hook import transcript_entries
from .integrations.harness_hooks import _codex_nested, _codex_tool
from .report import DECISIONS, _counts, _days, _wait, call_text, share_rules, when
from .policy2.compile import ENGINE_REASONS
from .signer.service import DEFAULT_POLICY, _dotenv, _escaped, _shown, evaluate, load_policy
from .view import ENGINE_RULES


def default_root():
    """Claude Code's transcripts' folder: projects/ in $CLAUDE_CONFIG_DIR when set (Claude Code's own setting for
    another config dir), else in ~/.claude, as install.user_settings finds its settings."""
    return os.path.join(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude"),
                        "projects")


def codex_root():
    """Codex sessions in $CODEX_HOME/sessions when set, else ~/.codex/sessions."""
    home = os.environ.get("CODEX_HOME")
    return os.path.join(os.path.realpath(home) if home else os.path.join(os.path.expanduser("~"), ".codex"),
                        "sessions")


def interpreter_root():
    """Open Interpreter sessions in $INTERPRETER_HOME/sessions when set, else ~/.openinterpreter/sessions."""
    home = os.environ.get("INTERPRETER_HOME")
    return os.path.join(os.path.realpath(home) if home else os.path.join(os.path.expanduser("~"), ".openinterpreter"),
                        "sessions")


def codex_roots():
    """Codex's default folders: sessions/ (codex_root) and archived_sessions/ beside it."""
    sessions = codex_root()
    return [sessions, os.path.join(os.path.dirname(sessions), "archived_sessions")]


def _session_from_path(path: str) -> str:
    """Best-effort session id from a Claude Code transcript's path under the root: a subagent's file
    (<session>/subagents/agent-*.jsonl, a workflow's agents' in <session>/subagents/workflows/<workflow>/) counts under
    its session."""
    folders = os.path.dirname(path).split(os.sep)
    if "subagents" in folders[1:]:
        return folders[folders.index("subagents", 1) - 1]
    base = os.path.basename(path)
    if base.endswith(".jsonl"):
        return base[:-6]
    return base


def _entry_time(entry: dict, key: str = "timestamp") -> datetime | None:
    """Time of a transcript entry if present (Claude Code uses 'timestamp'), UTC unless it says."""
    ts = entry.get(key)
    if isinstance(ts, str):
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
        except (ValueError, OverflowError):   # not a time, or one UTC can't hold (0001-01-01T00:00+05:00)
            pass
    return None


def _safe_open(path: str) -> tuple[Any, str | None]:
    """Open a regular file without following a symlink (graph._open_regular). Returns (file, error)."""
    try:
        return os.fdopen(_open_regular(path), "rb"), None
    except OSError as e:
        return None, str(e)


def _not_regular(path: str) -> str | None:
    """What `path` is, when it is no regular file (_safe_open refuses it), else None. A symlink is followed to say
    what it names: Linux's <(...) gives one to a pipe."""
    try:
        if stat.S_ISREG(os.lstat(path).st_mode):
            return None
        mode = os.stat(path).st_mode
    except OSError:   # missing (the open's own error says so), or a symlink to nothing
        return "a symlink, which audit doesn't follow" if os.path.islink(path) else None
    return ("a pipe (as <(...) gives); send it to --calls -" if stat.S_ISFIFO(mode) else
            "a symlink, which audit doesn't follow" if os.path.islink(path) else
            "a directory" if stat.S_ISDIR(mode) else "not a regular file")


def gemini_root():
    """Gemini CLI's sessions' folder: .gemini/tmp in $GEMINI_CLI_HOME when set (Gemini CLI's own setting for another
    home), else in ~ (gemini-cli 0.68: utils/paths.ts homedir, config/storage.ts getGlobalTempDir)."""
    return os.path.join(os.environ.get("GEMINI_CLI_HOME") or os.path.expanduser("~"), ".gemini", "tmp")


def gemini_roots():
    """Gemini CLI's default folders: its normal tmp folder (gemini_root) and its macOS Seatbelt sandbox tmp folder
    (.cache/.gemini/tmp under $GEMINI_CLI_HOME when set, else ~; gemini-cli: utils/paths.ts homedir,
    config/storage.ts getGlobalRuntimeDir and getGlobalTempDir)."""
    home = os.environ.get("GEMINI_CLI_HOME") or os.path.expanduser("~")
    return [gemini_root(), os.path.join(home, ".cache", ".gemini", "tmp")]


def _iter_transcripts(root: str, unreadable: list, suffixes: tuple = (".jsonl",)):
    """Yield (path, Claude Code session) for each file under root ending in one of `suffixes`, at any depth (a
    session's subagent files too). Follows no symlink; a folder it can't list goes into `unreadable`."""
    root = os.path.realpath(root)   # a root reached through a symlink (macOS /var, a linked ~/.claude) is still the root

    def failed(e):
        unreadable.append({"path": e.filename, "error": f"cannot list: {e}"})
    for dirpath, dirnames, filenames in os.walk(root, onerror=failed, followlinks=False):
        # in order: which file a copied call counts in (the first) is the same on every filesystem
        dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if not name.endswith(suffixes) or os.path.islink(path):
                continue
            try:   # stay inside root: a Windows directory junction is no symlink to islink, and the walk enters it
                if os.path.commonpath([root, os.path.realpath(path)]) != root:
                    continue
            except ValueError:   # another drive
                continue
            yield path, _session_from_path(os.path.relpath(path, root))


def _tool_uses(entry: dict):
    """(block, tool, args) for each tool_use block in a transcript line's message, as Claude Code and Cursor write it."""
    msg = entry.get("message") if isinstance(entry.get("message"), dict) else {}
    content = msg.get("content")
    for b in content if isinstance(content, list) else []:
        if isinstance(b, dict) and b.get("type") == "tool_use":
            yield (b, b.get("name") if isinstance(b.get("name"), str) else "",
                   b.get("input") if isinstance(b.get("input"), dict) else {})


def _claude_code(root: str, since_ts: float, unreadable: list):
    """Claude Code's reader: (time, session, tool, args) for each tool use in the transcripts under root, None for a
    line that isn't JSON. A tool use whose id and call were read already (a resumed or forked session's file repeats
    those it copied) is yielded once."""
    seen: set[bytes] = set()
    for path, session in _iter_transcripts(root, unreadable):
        f, err = _safe_open(path)
        if err:
            unreadable.append({"path": path, "error": err})
            continue
        try:
            for _n, entry in transcript_entries(f, final=True):
                if entry is None:
                    yield None
                    continue
                if entry.get("type") != "assistant":
                    continue
                at = _entry_time(entry)
                if at is not None and at.timestamp() < since_ts:
                    continue
                for b, tool, args in _tool_uses(entry):
                    try:   # the same id and call: a copy (a backend may reuse an id for another call)
                        key = isinstance(b.get("id"), str) and hashlib.sha256(json.dumps(
                            [b["id"], tool, args], sort_keys=True, default=str).encode()).digest()
                    except (RecursionError, ValueError):   # arguments the encoder can't take: counted
                        key = None
                    if key in seen:
                        continue
                    if key:
                        seen.add(key)
                    yield at, session, tool, args
        except OSError as e:   # a read that fails (a line nested past what json.loads takes is malformed)
            unreadable.append({"path": path, "error": f"cannot read: {type(e).__name__}: {e}"})
        finally:
            f.close()


_NESTED_UNREAD = ("a nested call the reader can't read",)   # a reader's item: counted, never decided


def _codex(root: str, since_ts: float, unreadable: list):
    """Read Codex rollouts as (time, session, tool, args), or None for an unreadable line.

    A response_item holds the Responses API item returned by the model. _codex_tool builds the PreToolUse payload
    Codex would give its hook; audit decides that form. Code Mode's nested tool calls are recorded only as the
    `item_completed` events of a rollout (_codex_nested maps them): each not already a response_item's call, by id, is
    yielded with a marker, or as _NESTED_UNREAD where it can't be read, so audit counts both.
    """
    seen: set[bytes] = set()
    seen_nested: set[str] = set()
    for path, session in _iter_transcripts(root, unreadable):
        if not os.path.basename(path).startswith("rollout-"):
            continue
        f, err = _safe_open(path)
        if err:
            unreadable.append({"path": path, "error": err})
            continue
        called: set[str] = set()   # the call ids of the file's response_items
        nested = []
        try:
            for _n, entry in transcript_entries(f, final=True):
                if entry is None:
                    yield None
                    continue
                payload = entry.get("payload")
                if entry.get("type") == "event_msg" and isinstance(payload, dict) and payload.get("type") == "item_completed":
                    at = _entry_time(entry)
                    if (at is None or at.timestamp() >= since_ts) and isinstance(payload.get("item"), dict):
                        nested.append((at, payload["item"]))
                    continue
                if entry.get("type") != "response_item":
                    continue
                if isinstance(payload, dict) and isinstance(payload.get("call_id"), str):
                    called.add(payload["call_id"])
                at = _entry_time(entry)
                if at is not None and at.timestamp() < since_ts:
                    continue
                item = entry.get("payload")
                if not isinstance(item, dict):
                    yield None
                    continue
                try:
                    mapped = _codex_tool(item)
                except RecursionError:
                    yield None
                    continue
                if mapped is None:  # no PreToolUse (write_stdin, text, or tool output)
                    continue
                tool, args = mapped
                call_id = item.get("call_id")
                try:  # copies dedup by id + mapped content; reused ids with other args still count
                    key = (hashlib.sha256(json.dumps([call_id, tool, args], sort_keys=True,
                                                     default=str).encode()).digest()
                           if isinstance(call_id, str) and call_id else None)
                except RecursionError:
                    key = None
                if key is not None and key in seen:
                    continue
                if key is not None:
                    seen.add(key)
                yield at, session, tool, args
            for at, item in nested:
                nested_id = item.get("id")
                if isinstance(nested_id, str) and (nested_id in called or nested_id in seen_nested):
                    continue   # a call the response_items hold, or this one again
                try:
                    mapped = _codex_nested(item)
                except RecursionError:
                    mapped = False
                if mapped is None:
                    continue
                if isinstance(nested_id, str):
                    seen_nested.add(nested_id)
                yield _NESTED_UNREAD if mapped is False else (at, session, *mapped, True)
        except OSError as e:
            unreadable.append({"path": path, "error": f"cannot read: {type(e).__name__}: {e}"})
        finally:
            f.close()


def _gemini_calls(entry: dict):
    """(time, call) for each tool call a Gemini CLI session record holds: a message line's own, those of a $set's full
    history (an older checkpoint) or of a pre-v0.39 session's messages. None for a record whose messages or tool calls
    aren't the lists and objects Gemini CLI writes."""
    holder = entry["$set"] if isinstance(entry.get("$set"), dict) else entry
    held = holder.get("messages", [entry])
    if not isinstance(held, list):
        yield None
        return
    for msg in held:
        if not isinstance(msg, dict):
            yield None
        elif msg.get("type") == "gemini" and "toolCalls" in msg:
            if not isinstance(msg["toolCalls"], list):
                yield None
                continue
            for c in msg["toolCalls"]:
                yield (_entry_time(c) or _entry_time(msg), c) if isinstance(c, dict) else None


def _gemini_layout(real: str):
    """(folder to walk, what stands above it in <project>/chats/...) for a ROOT that is Gemini CLI's tmp folder, the
    .gemini folder or a home that holds it, one project's folder or its chats folder; a ValueError for any other."""
    def has(*p):
        return os.path.isdir(os.path.join(real, *p))
    if has(".gemini", "tmp"):
        return os.path.join(real, ".gemini", "tmp"), []
    if os.path.basename(real) == ".gemini" and has("tmp"):
        return os.path.join(real, "tmp"), []
    if has("chats") and not has("chats", "chats"):   # a project: a project named chats holds one, a tmp holds that
        return real, [""]
    if os.path.basename(real) == "chats" and not has("chats"):
        return real, ["", "chats"]
    try:
        if os.path.basename(real) == "tmp" or any(os.path.isdir(os.path.join(real, d, "chats"))
                                                   for d in os.listdir(real)):
            return real, []
    except OSError:   # a folder it can't list: _iter_transcripts reports it
        return real, []
    raise ValueError(f"{real} is not a Gemini CLI folder: give its tmp folder (~/.gemini/tmp, or .gemini/tmp in "
                     "$GEMINI_CLI_HOME), a project's folder in it, or that project's chats folder")


def _gemini(root: str, since_ts: float, unreadable: list):
    """Gemini CLI's reader: (time, session, tool, args) for each tool call in the session files under root, its tmp
    folder, a project's or its chats folder (<project>/chats/session-*.jsonl, a subagent's chats/<parent session id>/<id>.jsonl, and the session-*.json
    and <id>.json written before v0.39), None for a record that isn't what Gemini CLI writes. A message is written
    again on each update: a call counts once in its session, by its id, as its last copy has it, and stays counted
    after a $rewindTo drops it."""
    seen: set[bytes] = set()
    folder, above = _gemini_layout(os.path.realpath(root))
    for path, _ in _iter_transcripts(folder, unreadable, (".jsonl", ".json")):
        parts = above + os.path.relpath(path, folder).split(os.sep)   # by depth: a project may be named chats
        own = len(parts) == 3 and parts[1] == "chats" and parts[2].startswith("session-")
        sub = len(parts) == 4 and parts[1] == "chats"
        if not own and not sub:
            continue   # the project's other files (logs.json, checkpoints, an activity log)
        f, err = _safe_open(path)
        if err:
            unreadable.append({"path": path, "error": err})
            continue
        session = parts[2] if sub else None   # a subagent's counts under its parent's session
        calls: dict = {}   # call id -> (time, tool, args), its last copy
        try:
            if path.endswith(".json"):
                try:
                    entries = [json.loads(f.read())]
                except (ValueError, RecursionError):
                    entries = [None]
            else:
                entries = (e for _n, e in transcript_entries(f, final=True))
            for entry in entries:
                if not isinstance(entry, dict):
                    yield None
                    continue
                if session is None and isinstance(entry.get("sessionId"), str):
                    session = entry["sessionId"]
                for item in _gemini_calls(entry):
                    if item is None:
                        yield None
                        continue
                    at, c = item
                    cid = c.get("id") if isinstance(c.get("id"), str) else (None, len(calls))   # no id: its own call
                    calls[cid] = (at, c.get("name") if isinstance(c.get("name"), str) else "",
                                  c.get("args") if isinstance(c.get("args"), dict) else {})
        except OSError as e:
            unreadable.append({"path": path, "error": f"cannot read: {type(e).__name__}: {e}"})
        finally:
            f.close()
        session = session or parts[2].rsplit(".", 1)[0]
        for cid, (at, tool, args) in calls.items():
            if at is not None and at.timestamp() < since_ts:
                continue
            try:   # the same id and call in another file of the session (a resumed pre-v0.39 session's .jsonl
                # repeats its .json's): a copy
                key = isinstance(cid, str) and hashlib.sha256(json.dumps(
                    [session, cid, tool, args], sort_keys=True, default=str).encode()).digest()
            except (RecursionError, ValueError):   # arguments the encoder can't take: counted
                key = None
            if key in seen:
                continue
            if key:
                seen.add(key)
            yield at, session, tool, args


def cursor_root():
    """Cursor's transcripts' folder, for both its IDE's agent and the cursor-agent CLI."""
    return os.path.join(os.path.expanduser("~"), ".cursor", "projects")


def _cursor(root: str, since_ts: float, unreadable: list):
    """Cursor's reader: (None, session, tool, args) for each tool use in the agent transcripts under root, which is
    the projects folder, one project's folder or its agent-transcripts folder (<project>/agent-transcripts/<id>/
    <id>.jsonl, an older build's flat <id>.jsonl, a subagent's in <id>/subagents/, which counts under <id>), None for
    a line that isn't JSON. A line has no time and no id: a file
    last written before since_ts is skipped and one written since counts whole, and every line counts, copies too."""
    real = os.path.realpath(root)
    # root may be the projects folder, one project's folder, or that project's agent-transcripts folder
    if os.path.basename(real) == "agent-transcripts":
        above = ["", "agent-transcripts"]
    elif os.path.isdir(os.path.join(real, "agent-transcripts")):
        above = [""]
    else:
        above = []
    for path, _ in _iter_transcripts(root, unreadable):
        folders = above + os.path.relpath(path, real).split(os.sep)
        if len(folders) < 3 or folders[1] != "agent-transcripts":
            continue
        f, err = _safe_open(path)
        if err:
            unreadable.append({"path": path, "error": err})
            continue
        try:
            if os.fstat(f.fileno()).st_mtime < since_ts:
                continue
            for _n, entry in transcript_entries(f, final=True):
                if entry is None:
                    yield None
                elif entry.get("role") == "assistant":
                    for _b, tool, args in _tool_uses(entry):
                        yield None, folders[2].removesuffix(".jsonl"), tool, args
        except OSError as e:
            unreadable.append({"path": path, "error": f"cannot read: {type(e).__name__}: {e}"})
        finally:
            f.close()


def cline_root():
    """Cline's sessions' folder (v4 and later), as the Cline SDK resolves it: $CLINE_SESSION_DATA_DIR, else sessions/
    in $CLINE_DATA_DIR, else data/sessions in $CLINE_DIR or ~/.cline."""
    data = os.environ.get("CLINE_DATA_DIR", "").strip() or os.path.join(
        os.environ.get("CLINE_DIR", "").strip() or os.path.join(os.path.expanduser("~"), ".cline"), "data")
    return os.environ.get("CLINE_SESSION_DATA_DIR", "").strip() or os.path.join(data, "sessions")


def cline_roots():
    """Cline's default folders: its sessions' folder (cline_root), and the tasks' folder that releases before 4.0 kept
    in VS Code's global storage, which Cline 4 reads but doesn't move: on macOS, Linux and Windows."""
    home = os.path.expanduser("~")
    storage = [os.path.join(home, "Library", "Application Support", "Code"), os.path.join(home, ".config", "Code")]
    if os.environ.get("APPDATA", "").strip():
        storage.append(os.path.join(os.environ["APPDATA"].strip(), "Code"))
    return [cline_root(), *(os.path.join(s, "User", "globalStorage", "saoudrizwan.claude-dev", "tasks")
                            for s in storage)]


def _cline(root: str, since_ts: float, unreadable: list):
    """Cline's reader: (time, task, tool, args) for each tool_use block of an assistant message in the tasks under
    root, a v4 sessions folder (<id>/<id>.messages.json, {"messages": [...]}) or a pre-v4 tasks folder
    (<id>/api_conversation_history.json, a list of messages). A message's time is its `ts` (ms), else the file's
    modification time; a file that isn't JSON of that shape is one malformed entry. Follows no symlink, and stays
    inside root as Claude Code's reader does."""
    root = os.path.realpath(root)
    try:
        tasks = sorted(os.listdir(root))
    except OSError as e:
        unreadable.append({"path": root, "error": f"cannot list: {e}"})
        return
    for task in tasks:
        if os.path.islink(os.path.join(root, task)):
            continue
        for path in (os.path.join(root, task, f"{task}.messages.json"),
                     os.path.join(root, task, "api_conversation_history.json")):
            if not os.path.lexists(path):
                continue
            try:   # a Windows directory junction is no symlink to islink
                if os.path.commonpath([root, os.path.realpath(path)]) != root:
                    continue
            except ValueError:   # another drive
                continue
            f, err = _safe_open(path)
            if err:
                unreadable.append({"path": path, "error": err})
                continue
            try:
                with f:
                    mtime, doc = os.fstat(f.fileno()).st_mtime, json.load(f)
            except OSError as e:
                unreadable.append({"path": path, "error": f"cannot read: {type(e).__name__}: {e}"})
                continue
            except (ValueError, RecursionError):   # not JSON (or not UTF-8), or nested past what json.load takes
                yield None
                continue
            messages = doc.get("messages") if isinstance(doc, dict) else doc
            if not isinstance(messages, list):
                yield None
                continue
            for m in messages:
                if not isinstance(m, dict) or m.get("role") != "assistant" or not isinstance(m.get("content"), list):
                    continue
                ts = m.get("ts")
                try:
                    at = datetime.fromtimestamp(ts / 1000 if type(ts) in (int, float) else mtime, timezone.utc)
                except (OverflowError, OSError, ValueError):   # a ts no date holds
                    at = datetime.fromtimestamp(mtime, timezone.utc)
                if at.timestamp() < since_ts:
                    continue
                for b in m["content"]:
                    if isinstance(b, dict) and b.get("type") == "tool_use":
                        yield (at, task, b.get("name") if isinstance(b.get("name"), str) else "",
                               b.get("input") if isinstance(b.get("input"), dict) else {})


def qwen_root():
    """Qwen Code's sessions' folder: projects/ in its runtime folder, which is $QWEN_RUNTIME_DIR when set, else
    $QWEN_HOME (Qwen Code's own folder, not a home that holds .qwen), else ~/.qwen (Qwen Code 0.27.4:
    Storage.getRuntimeBaseDir, getGlobalQwenDir)."""
    base = os.environ.get("QWEN_RUNTIME_DIR") or os.environ.get("QWEN_HOME") or os.path.join(
        os.path.expanduser("~"), ".qwen")
    return os.path.join(os.path.expanduser(base), "projects")


def _qwen_layout(real: str):
    """(folder to walk, what stands above it in <project>/chats/<id>.jsonl) for a ROOT that is Qwen Code's runtime
    folder, its projects folder, one project's folder or its chats folder; a ValueError for any other."""
    def has(*p):
        return os.path.isdir(os.path.join(real, *p))
    if os.path.basename(real) != "projects" and has("projects") and not has("chats"):   # ~/.qwen, or $QWEN_HOME
        return os.path.join(real, "projects"), []
    if has("chats") and not has("chats", "chats"):   # a project: a project named chats holds one, projects holds that
        return real, [""]
    if os.path.basename(real) == "chats" and not has("chats"):
        return real, ["", "chats"]
    try:
        if os.path.basename(real) == "projects" or any(os.path.isdir(os.path.join(real, d, "chats"))
                                                       for d in os.listdir(real)):
            return real, []
    except OSError:   # a folder it can't list: _iter_transcripts reports it
        return real, []
    raise ValueError(f"{real} is not a Qwen Code folder: give its projects folder (~/.qwen/projects, or projects in "
                     "$QWEN_RUNTIME_DIR or $QWEN_HOME), the folder that holds it, a project's folder in it, or that "
                     "project's chats folder")


def _qwen(root: str, since_ts: float, unreadable: list):
    """Qwen Code's reader: (time, session, tool, args) for each tool call in the sessions under root, its projects
    folder, the runtime folder that holds it, a project's or its chats folder (<project>/chats/<session id>.jsonl, as
    Qwen Code 0.27.4 writes them). A call is a functionCall part of an `assistant` record's message, or, when no
    such part has its id, a `ui_telemetry` tool_call record: a background agent's call (its memory extractor's) has only
    that one, and its PreToolUse hook sees it, so it counts as the hook would have seen it. A call counts once in its
    session, by its id, at its record's time (`qwen --continue` appends to the same file and writes no earlier call
    again). A line that isn't JSON, or an assistant record whose message isn't the object and parts Qwen Code writes,
    is a malformed entry. A session file with no Qwen Code record in it (none with a sessionId and a type) can't be
    read as one: it goes into `unreadable`, never counts as a session with no calls."""
    seen: set[bytes] = set()
    folder, above = _qwen_layout(os.path.realpath(root))
    for path, _ in _iter_transcripts(folder, unreadable):
        parts = above + os.path.relpath(path, folder).split(os.sep)   # by depth: a project may be named chats
        if len(parts) != 3 or parts[1] != "chats":
            continue   # the project's other files
        f, err = _safe_open(path)
        if err:
            unreadable.append({"path": path, "error": err})
            continue
        session, records, bad = None, 0, []
        calls: dict = {}   # call id -> (time, tool, args), its first copy
        logged: dict = {}   # call id -> (time, tool, args) of a ui_telemetry tool_call record, its first copy
        try:
            for _n, entry in transcript_entries(f, final=True):
                if not isinstance(entry, dict):
                    bad.append(None)
                    continue
                if isinstance(entry.get("sessionId"), str) and isinstance(entry.get("type"), str):
                    records += 1
                    session = session or entry["sessionId"]
                logged_call = _qwen_logged(entry)
                if logged_call is None:
                    bad.append(None)
                elif logged_call and logged_call[0] not in logged:
                    logged[logged_call[0]] = (_entry_time(entry), *logged_call[1:])
                for item in _qwen_calls(entry):
                    if item is None:
                        bad.append(None)
                        continue
                    cid, c = item
                    cid = cid if cid is not None else (None, len(calls))   # no id: a call of its own
                    if cid not in calls:
                        calls[cid] = (_entry_time(entry), c.get("name") if isinstance(c.get("name"), str) else "",
                                      c.get("args") if isinstance(c.get("args"), dict) else {})
        except OSError as e:
            unreadable.append({"path": path, "error": f"cannot read: {type(e).__name__}: {e}"})
            continue
        finally:
            f.close()
        if not records:   # nothing Qwen Code writes: unreadable, not a clean session
            unreadable.append({"path": path, "error": "no Qwen Code session record in it"
                               + (f" ({len(bad)} lines that aren't one)" if bad else " (an empty file)")})
            continue
        yield from bad
        for cid, call in logged.items():   # a call only its telemetry holds: a background agent's, which the hook saw
            calls.setdefault(cid, call)
        session = session or parts[2].rsplit(".", 1)[0]
        for cid, (at, tool, args) in calls.items():
            if at is not None and at.timestamp() < since_ts:
                continue
            try:   # the same id and call in another file of the session: a copy
                key = isinstance(cid, str) and hashlib.sha256(json.dumps(
                    [session, cid, tool, args], sort_keys=True, default=str).encode()).digest()
            except (RecursionError, ValueError):   # arguments the encoder can't take: counted
                key = None
            if key in seen:
                continue
            if key:
                seen.add(key)
            yield at, session, tool, args


def _qwen_logged(entry: dict):
    """(call id, tool, args) of a Qwen Code `ui_telemetry` record of a tool call (`qwen-code.tool_call`), () for any
    other record, None for one whose call id, name or args aren't what Qwen Code writes. Qwen Code logs every call it
    runs this way, its session's own (which also have a functionCall record) and a background agent's, such as its
    memory extractor's, which have no other record: Qwen Code 0.27.4 sends both to the PreToolUse hook."""
    if entry.get("type") != "system" or entry.get("subtype") != "ui_telemetry":
        return ()
    payload = entry.get("systemPayload")
    event = payload.get("uiEvent") if isinstance(payload, dict) else None
    if not isinstance(event, dict) or event.get("event.name") != "qwen-code.tool_call":
        return ()
    cid, name, args = event.get("call_id"), event.get("function_name"), event.get("function_args")
    if not isinstance(cid, str) or not isinstance(name, str) or not isinstance(args, dict):
        return None
    return cid, name, args


def _qwen_calls(entry: dict):
    """(call id, functionCall) for each functionCall part of a Qwen Code `assistant` record's message; a call with no
    id is its own call. None for a message or part that isn't the object Qwen Code writes."""
    if entry.get("type") != "assistant":
        return
    msg = entry.get("message")
    parts = msg.get("parts") if isinstance(msg, dict) else None
    if not isinstance(parts, list):
        yield None
        return
    for p in parts:
        if not isinstance(p, dict):
            yield None
        elif "functionCall" in p:
            c = p["functionCall"]
            if not isinstance(c, dict):
                yield None
            else:
                yield (c["id"] if isinstance(c.get("id"), str) else None), c


def _xdg_data_root(app: str) -> str:
    """`app` in $XDG_DATA_HOME when set, else ~/.local/share (also on Windows)."""
    return os.path.join(os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share"),
                        app)


def opencode_root():
    """OpenCode's data folder: opencode in $XDG_DATA_HOME when set, else ~/.local/share (also on Windows)."""
    return _xdg_data_root("opencode")


def kilo_root():
    """Kilo Code's data folder: kilo in $XDG_DATA_HOME when set, else ~/.local/share (also on Windows)."""
    return _xdg_data_root("kilo")


def _indefinite(label: str) -> str:
    return f"an {label}" if label[:1].lower() in "aeiou" else f"a {label}"


def _opencode_db(real: str, prefix: str = "opencode", label: str = "OpenCode",
                 folder: str = "~/.local/share/opencode") -> str:
    """The database in the folder a ROOT names, an agent's data folder; else a ValueError naming what to give (a
    folder that holds the agent's folder, or one without a database, is not read as a clean zero)."""
    try:
        names = sorted(n for n in os.listdir(real) if n.startswith(prefix) and n.endswith(".db"))
    except OSError as e:   # a folder that can't be listed (mode 000): an unreadable default, an error as a ROOT
        raise ValueError(f"cannot list {real}: {e.strerror or e}") from None
    default = f"{prefix}.db"
    if default in names:
        return os.path.join(real, default)
    if names:   # another channel's (<prefix>-<channel>.db), when it is the only one
        if len(names) == 1:
            return os.path.join(real, names[0])
        raise ValueError(f"{real} holds {len(names)} {label} databases ({', '.join(names)}): give the one to read")
    raise ValueError(f"{real} is not {label}'s data folder: give the folder that holds {default} ({folder})")


def _opencode_errors(db: str, e: sqlite3.Error, label: str = "OpenCode") -> ValueError:
    """What a sqlite3 error means for OpenCode/Kilo's database: not one (a file that isn't SQLite, or has no session
    and part tables), or one that can't be read now (locked, no permission), said as it is."""
    msg = str(e)
    if "not a database" in msg or "no such table" in msg:
        return ValueError(f"{db} is not {_indefinite(label)} database ({msg})")
    return ValueError(f"cannot read {db}: {msg}" + ("; try again" if "locked" in msg or "busy" in msg else ""))


def _opencode(root: str, since_ts: float, unreadable: list, *, prefix: str = "opencode",
              label: str = "OpenCode", folder: str = "~/.local/share/opencode", check_v2: bool = True):
    """OpenCode/Kilo's reader: (time, session, tool, args) for each tool call in the `part` table of its database
    (ROOT: its data folder), as OpenCode 1.x / Kilo Code writes it. A call counts under its session's root (a
    subagent's session has a parent_id), at the time it started; a part still pending is not a call yet. A call counts
    once by its call id, tool, arguments and start time, not by its session (a forked session copies every part of its
    parent, with the same call id): in the first session that holds it; a part without a call id is always counted.
    None for a part whose JSON has "type":"tool" and isn't a tool call's shape. When `check_v2` is set, OpenCode 2.x's
    database (session_v2 or session_part) is refused."""
    db = _opencode_db(os.path.realpath(root), prefix=prefix, label=label, folder=folder)
    err = _not_regular(db)
    if err:
        unreadable.append({"path": db, "error": f"cannot read: {err}"})
        return
    try:   # read only: the agent may be running, and its -wal file is read with the database
        con = sqlite3.connect(pathlib.Path(db).as_uri() + "?mode=ro", uri=True)   # as_uri escapes # ? and %
    except sqlite3.Error as e:
        raise _opencode_errors(db, e, label=label) from None
    seen: set[bytes] = set()
    try:
        kinds = dict(con.execute("SELECT name, type FROM sqlite_master"))
        if check_v2 and {"session_v2", "session_part"} & set(kinds):   # 2.0 to 2.2 have session_v2 only
            raise ValueError(f"{db} is OpenCode 2.x's database, which isn't read yet: turn its sessions into a "
                             f"calls file and use --calls FILE --agent opencode")
        if kinds.get("session") != "table" or kinds.get("part") != "table":   # a view can make the read run forever
            raise ValueError(f"{db} is not {_indefinite(label)} database (it has no session and part tables)")
        parent = dict(con.execute("SELECT id, parent_id FROM session"))
        for session, created, data in con.execute(
                "SELECT session_id, time_created, data FROM part WHERE data LIKE '%\"type\":\"tool\"%'"):
            try:
                part = json.loads(data)
            except (TypeError, ValueError, RecursionError):
                part = None
            state = part.get("state") if isinstance(part, dict) else None
            if (not isinstance(part, dict) or part.get("type") != "tool" or not isinstance(part.get("tool"), str)
                    or not isinstance(state, dict) or not isinstance(state.get("input"), dict)
                    or not isinstance(session, str)):
                yield None
                continue
            if state.get("status") == "pending":
                continue
            start = state["time"].get("start") if isinstance(state.get("time"), dict) else None
            ms = start if isinstance(start, (int, float)) and not isinstance(start, bool) else created
            try:
                at = datetime.fromtimestamp(ms / 1000, timezone.utc)
            except (TypeError, ValueError, OverflowError, OSError):
                at = None
            if at is not None and at.timestamp() < since_ts:
                continue
            if isinstance(part.get("callID"), str):
                try:
                    key = hashlib.sha256(json.dumps([part["callID"], part["tool"], state["input"], ms],
                                                    sort_keys=True, default=str).encode()).digest()
                except (RecursionError, ValueError):
                    key = None
                if key in seen:
                    continue
                if key:
                    seen.add(key)
            top, hops = session, 0
            while parent.get(top) and hops < 100:   # the session at the top of the chain (a cycle ends at the cap)
                top, hops = parent[top], hops + 1
            yield at, top, part["tool"], state["input"]
    except sqlite3.Error as e:
        raise _opencode_errors(db, e, label=label) from None
    finally:
        con.close()


def _kilo(root: str, since_ts: float, unreadable: list):
    """Kilo Code's reader: (time, session, tool, args) for each tool call in the `part` table of kilo.db
    (ROOT: its data folder), with the same schema as OpenCode 1.x."""
    yield from _opencode(root, since_ts, unreadable, prefix="kilo", label="Kilo Code",
                         folder="~/.local/share/kilo", check_v2=False)


def copilot_root():
    """GitHub Copilot CLI's sessions' folder: session-state/ in $COPILOT_HOME when set (Copilot CLI's own setting for
    another config folder; its hooks file moves with it too), else in ~/.copilot (the Copilot SDK's docs:
    setup/local-cli.md, setup/multi-tenancy.md)."""
    return os.path.join(os.environ.get("COPILOT_HOME") or os.path.join(os.path.expanduser("~"), ".copilot"),
                        "session-state")


def _copilot_layout(real: str):
    """(folder to walk, what stands above it in <session id>/events.jsonl) for a ROOT that is Copilot CLI's
    session-state folder, the folder that holds it ($COPILOT_HOME, ~/.copilot) or one session's folder; a ValueError
    for any other."""
    if os.path.isdir(os.path.join(real, "session-state")):
        return os.path.join(real, "session-state"), []
    if os.path.isfile(os.path.join(real, "events.jsonl")):   # one session's folder
        return real, [os.path.basename(real)]
    try:
        if os.path.basename(real) == "session-state" or any(os.path.isfile(os.path.join(real, d, "events.jsonl"))
                                                            for d in os.listdir(real)):
            return real, []
    except OSError:   # a folder it can't list: _iter_transcripts reports it
        return real, []
    raise ValueError(f"{real} is not a Copilot CLI folder: give its session-state folder (~/.copilot/session-state, "
                     "or session-state in $COPILOT_HOME), the folder that holds it, or one session's folder in it")


def _copilot(root: str, since_ts: float, unreadable: list):
    """GitHub Copilot CLI's reader: (time, session, tool, args) for each tool call in the sessions under root
    (<session id>/events.jsonl, one event a line). A call is a `tool.execution_start` event, which Copilot CLI writes
    for each call the model asks for, before its permission check, so a call the person turned down counts too; a
    sub-agent's calls are in its parent session's file (with `agentId`) and count there. A call's time is the
    event's `occurredAt` (on a copy recorded later), else its `timestamp`. A call counts once in its session, by its
    id: a resumed session, or an event written twice, repeats it. A line that isn't JSON, or a tool.execution_start
    whose data, toolName or arguments aren't what Copilot CLI writes, is a malformed entry; the session's other
    events and files aren't read. A file with neither a `session.start` nor a `tool.execution_start` event in it (a
    format the reader doesn't know) goes into `unreadable`, never counts as a session with no calls."""
    seen: set[bytes] = set()
    folder, above = _copilot_layout(os.path.realpath(root))
    for path, _ in _iter_transcripts(folder, unreadable):
        parts = above + os.path.relpath(path, folder).split(os.sep)
        if len(parts) != 2 or parts[1] != "events.jsonl":
            continue   # a session's other files
        f, err = _safe_open(path)
        if err:
            unreadable.append({"path": path, "error": err})
            continue
        session, known, bad = parts[0], False, 0
        try:
            for _n, entry in transcript_entries(f, final=True):
                if entry is None:
                    bad += 1   # counted once the file reads as Copilot CLI's
                    continue
                known = known or entry.get("type") in ("session.start", "tool.execution_start")
                if entry.get("type") != "tool.execution_start":
                    continue
                call = _copilot_call(entry)
                if call is None:
                    yield None
                    continue
                at, cid, tool, args = call
                if at is not None and at.timestamp() < since_ts:
                    continue
                try:   # the same id and call again: a copy
                    key = cid is not None and hashlib.sha256(json.dumps(
                        [session, cid, tool, args], sort_keys=True, default=str).encode()).digest()
                except (RecursionError, ValueError):   # arguments the encoder can't take: counted
                    key = None
                if key in seen:
                    continue
                if key:
                    seen.add(key)
                yield at, session, tool, args
        except OSError as e:   # a read that fails (a line nested past what json.loads takes is malformed)
            unreadable.append({"path": path, "error": f"cannot read: {type(e).__name__}: {e}"})
            continue
        finally:
            f.close()
        if not known:   # no event Copilot CLI writes: unreadable, not a clean session
            unreadable.append({"path": path, "error": "no Copilot CLI session event in it"})
            continue
        yield from [None] * bad


def _copilot_call(entry: dict):
    """(time, call id, tool, args) of a Copilot CLI `tool.execution_start` event, None for one whose data isn't an
    object, whose toolName isn't text or whose arguments aren't an object (absent arguments are none)."""
    data = entry.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("toolName"), str):
        return None
    args = data.get("arguments")
    if args is None:
        args = {}
    if not isinstance(args, dict):
        return None
    cid = data.get("toolCallId")
    return (_entry_time(entry, "occurredAt") or _entry_time(entry), cid if isinstance(cid, str) else None,
            data["toolName"], args)


def _lenient(read, folder: str, unreadable: list):
    """A default folder's reader: a folder it refuses (an agent's folder that holds no sessions yet) is unreadable, and
    the other agents' folders are still read; an explicit ROOT it refuses is an error."""
    try:
        yield from read
    except ValueError as e:
        unreadable.append({"path": folder, "error": str(e)})


# one entry per agent: its name, its default folder or folders (read when audit runs, so the env var that moves one
# counts), where they are as a person reads it, and its reader (root, since_ts, unreadable) -> iterable of
# (time, session, tool, args), None for a line it counts as malformed
READERS = {"claude": (default_root, "$CLAUDE_CONFIG_DIR/projects when it is set, else ~/.claude/projects",
                      _claude_code),
           "codex": (codex_roots, "$CODEX_HOME/sessions and $CODEX_HOME/archived_sessions when it is set, else "
                     "~/.codex/sessions and ~/.codex/archived_sessions", _codex),
           "interpreter": (interpreter_root, "$INTERPRETER_HOME/sessions when it is set, else "
                           "~/.openinterpreter/sessions", _codex),
           "cursor": (cursor_root, "~/.cursor/projects", _cursor),
           "cline": (cline_roots, "$CLINE_SESSION_DATA_DIR, else $CLINE_DATA_DIR/sessions, else "
                     "~/.cline/data/sessions ($CLINE_DIR moves ~/.cline); and before 4.0, saoudrizwan.claude-dev/tasks "
                     "in VS Code's global storage", _cline),
           "gemini": (gemini_roots, "$GEMINI_CLI_HOME/.gemini/tmp and $GEMINI_CLI_HOME/.cache/.gemini/tmp when "
                      "GEMINI_CLI_HOME is set, else ~/.gemini/tmp and ~/.cache/.gemini/tmp", _gemini),
           "opencode": (opencode_root, "$XDG_DATA_HOME/opencode when it is set, else ~/.local/share/opencode "
                        "(opencode.db)", _opencode),
           "kilo": (kilo_root, "$XDG_DATA_HOME/kilo when it is set, else ~/.local/share/kilo (kilo.db)", _kilo),
           "qwen": (qwen_root, "$QWEN_RUNTIME_DIR/projects when it is set, else $QWEN_HOME/projects, else "
                    "~/.qwen/projects", _qwen),
           "copilot": (copilot_root, "$COPILOT_HOME/session-state when it is set, else ~/.copilot/session-state",
                       _copilot)}


def _defaults(default) -> list[str]:
    """The folders a READERS entry's default gives (one, or a list), those that exist, each once (an env var can name
    another default's folder)."""
    folders, seen, found = default(), set(), []
    for f in [folders] if isinstance(folders, str) else folders:
        if os.path.isdir(f) and os.path.realpath(f) not in seen:
            seen.add(os.path.realpath(f))
            found.append(f)
    return found


def _agent(name: str | None) -> str | None:
    """An agent's name as init --agent takes it: claude-code is the name Claude Code's reader had before it took
    init's (claude)."""
    return "claude" if name == "claude-code" else name


def _no_reader(agent: str) -> str:
    """What to do with an agent's sessions when no reader reads them: a ROOT can't help."""
    return f"no reader for {agent}'s sessions yet; turn them into a calls file and use --calls FILE --agent {agent}"


def _calls(f, name: str, since_ts: float, unreadable: list):
    """The reader of a plain calls file, open as f (binary): one JSON object a line, with `tool` (a string) and `args`
    (an object), and optionally `time` (ISO-8601) and `session` (else the call counts under `name`). A line without
    `tool` and `args`, or with a `time` that isn't one, is malformed."""
    try:
        for _n, entry in transcript_entries(f, final=True):
            if entry is None or not isinstance(entry.get("tool"), str) or not isinstance(entry.get("args"), dict):
                yield None
                continue
            at = _entry_time(entry, "time")
            if at is None and entry.get("time") is not None:   # an epoch number, or text no date reads
                yield None
                continue
            if at is not None and at.timestamp() < since_ts:
                continue
            session = entry.get("session")
            yield at, session if isinstance(session, str) else name, entry["tool"], entry["args"]
    except OSError as e:
        unreadable.append({"path": name, "error": f"cannot read: {type(e).__name__}: {e}"})
    finally:
        if f is not getattr(sys.stdin, "buffer", None):
            f.close()


def audit(root: str | None = None, policy_path: str | None = None, since: str | None = None, show: bool = False,
          agent: str | None = None, calls: str | None = None) -> dict:
    """Replay tool calls and return the report dict: those of a calls file (`calls`, mapped as `agent`'s hook maps
    them), else those under root (Claude Code's folder, or `agent`'s reader's), else those in every reader's default
    folder that exists.

    Counts malformed lines and unreadable files. Never writes.
    """
    now = time.time()
    try:
        since_ts = when(since, now) if since else 0.0
    except argparse.ArgumentTypeError as e:   # report's --since type: here an unreadable --since is a ValueError
        raise ValueError(str(e)) from None
    if since_ts >= now:
        raise ValueError(f"--since {since[:40]!r} is not in the past")
    engine = load_policy(policy_path or DEFAULT_POLICY)
    unreadable: list[dict] = []
    agent = _agent(agent)
    if calls is not None:
        if calls == "-":
            if sys.stdin is None:   # started with stdin closed (<&-)
                raise OSError("--calls -: there is no standard input to read")
            f, label = sys.stdin.buffer, "stdin"
        else:
            f, err = _safe_open(calls)
            if err:
                what = _not_regular(calls)
                raise OSError(f"cannot read the calls file: {f'{calls} is {what}' if what else err}")
            label = os.path.basename(calls)
        sources = [(agent or "other", calls, _calls(f, label, since_ts, unreadable))]
    elif agent is not None and (root is None or agent not in READERS):
        raise ValueError(f"--agent {agent} needs a ROOT or --calls FILE" if agent in READERS else _no_reader(agent))
    elif root is not None:
        name = agent or "claude"
        sources = [(name, root, READERS[name][2](root, since_ts, unreadable))]
    else:
        sources, seen_folders = [], set()
        for name, (default, _, read) in READERS.items():
            for folder in _defaults(default):
                real = os.path.realpath(folder)
                if real in seen_folders:
                    continue
                seen_folders.add(real)
                sources.append((name, folder, _lenient(read(folder, since_ts, unreadable), folder, unreadable)))

    counts = {"allow": 0, "ask": 0, "deny": 0, "flag": 0}
    by_rule: dict[str, int] = {}
    unread_causes: collections.Counter = collections.Counter()   # TK-SHELL-PARSE holds by their cause (#745)
    # lean: every call is kept in memory (about 1 KB each, 2 KB with --json, measured on 158k calls; --show text is
    # capped at report.CALL_WIDTH); stream the report's lines instead if a real transcript folder outgrows that
    calls_out: list[dict] = []
    skipped_malformed = nested_read = nested_unread = 0
    agents: dict[str, dict] = {}

    for name, folder, read in sources:
        start = len(calls_out)
        hook = name if name in AGENT_NAMES else None   # map the calls' names as that agent's hook does
        for item in read:
            if item is None:
                skipped_malformed += 1
                continue
            if item is _NESTED_UNREAD:
                nested_unread += 1
                continue
            at, session, tool, args, *nested = item
            nested_read += bool(nested)
            blocked = None
            if hook:
                try:   # as the live hook: a call it denies before mapping (a tool whose calls it can't see),
                    # then mapped
                    blocked = _blocked(hook, {"tool_name": tool, "tool_input": args}, json.dumps(
                        {"tool_name": tool, "tool_input": args, "toolCall": {"name": tool, "args": args}}))
                    reader_paths = args.get("paths") if hook == "interpreter" and isinstance(args, dict) else []
                    reader_paths = ([path for path in reader_paths if isinstance(path, str)]
                                    if isinstance(reader_paths, list) else [])
                    tool, args = hook_tool(hook, tool, args)
                    if reader_paths and isinstance(args, dict):
                        hook_paths = args.get("paths")
                        hook_paths = ([path for path in hook_paths if isinstance(path, str)]
                                      if isinstance(hook_paths, list) else [])
                        args["paths"] = list(dict.fromkeys([*hook_paths, *reader_paths]))
                except RecursionError:   # nested past what the mapping takes, as json.loads counts such a line
                    skipped_malformed += 1
                    continue
                except UnreadableCall:   # a call the mapping can't read (Cline's; goose's, which its v2 hook blocks)
                    blocked = True
            try:   # as the signer decides it: an MCP tool also as mcp:<server>/<tool> and under its bare name,
                # PowerShell also as a shell line; a shell command its parser can't read is held (TK-SHELL-PARSE)
                decision = {"verdict": "deny", "rule_ids": ["TK-HOOK-BLOCKED"]} if blocked else \
                    evaluate(engine, tool, args)[0]
            except RecursionError:   # nesting the signer refuses (it denies an engine error itself)
                decision = {"verdict": "deny", "rule_ids": ["TK-ENGINE-ERROR"]}
            verdict = decision.get("verdict", "allow")
            counts[verdict] = counts.get(verdict, 0) + 1
            for rid in decision.get("rule_ids") or []:
                by_rule[rid] = by_rule.get(rid, 0) + 1
            rec = {
                "agent": name,
                "session": session,
                "time": at.isoformat() if at else None,
                "tool": tool,
                "verdict": verdict,
                "rule_ids": decision.get("rule_ids") or [],
            }
            if decision.get("unread"):   # why the policy couldn't read the call, when the engine says (#745)
                rec["unread"] = decision["unread"]
                if "TK-SHELL-PARSE" in rec["rule_ids"]:
                    unread_causes[decision["unread"]] += 1
            if show:   # what an approver sees: redacted as the signer redacts it (.env content too)
                rec["text"] = call_text(tool, _shown(tool, scrub(args), _dotenv(args)))
            calls_out.append(rec)
        mine = calls_out[start:]
        if name in agents:   # an agent's second default folder: its counts add to the first's
            a = agents[name]
            a["folder"] = [*([a["folder"]] if isinstance(a["folder"], str) else a["folder"]), folder]
            a["calls"] += len(mine)
            a["session_ids"] |= {c["session"] for c in mine}
        else:
            agents[name] = {"folder": folder, "calls": len(mine), "session_ids": {c["session"] for c in mine}}
    for a in agents.values():
        a["sessions"] = len(a.pop("session_ids"))
    calls_file, calls = calls is not None, calls_out

    times = [datetime.fromisoformat(c["time"]).timestamp() for c in calls if c["time"]]
    first = min(times, default=None)
    span = now - max(since_ts, first or since_ts) if since else max(times) - first if times else 0
    report = {
        "span_s": round(span),
        "holds_a_day": round(counts["ask"] * 86400 / span, 1) if span >= 86400 else None,
        "disclaimer": "a replay against today's policy, not a signed record",
        "policy": policy_path or DEFAULT_POLICY,
        "policy_hash": engine.policy_hash,
        "since": since,
        # --since's window in seconds since the epoch: --share counts each day (or week, over 28 days) of it from its start, never printed
        "window": [since_ts, now] if since else None,
        "sessions": len({(c["agent"], c["session"]) for c in calls}),
        "agents": agents,
        "calls_file": calls_file,
        "counts": counts,
        "by_rule": by_rule,
        "unread_causes": dict(unread_causes),
        "reasons": {**{i: ENGINE_RULES[i] for i in by_rule if i in ENGINE_RULES},   # what each rule is, as the viewer says it
                    **{r["id"]: r.get("reason") or r.get("label", "") for _, r, *_ in engine.rules if r["id"] in by_rule}},
        # the policy's section of each rule: an engine check has none
        "sections": {r["id"]: sec for sec, r, *_ in engine.rules if r["id"] in by_rule},
        "skipped_malformed": skipped_malformed,
        "nested_calls": {"read": nested_read, "unread": nested_unread},
        "unreadable": unreadable,
        "calls": calls,
    }
    return report


def _nested_line(report: dict) -> str:
    """How many of Codex Code Mode's nested calls the reader decided (counted among the calls) and how many it could
    not read (counted in none), so an undercount is never silent."""
    n = report["nested_calls"]
    return f"Codex Code Mode nested calls: {n['read']:,} read, {n['unread']:,} not readable (not decided)"


def format_report(report: dict, as_json: bool = False, every: bool = False) -> str:
    """The report as text: what Tracekit would have stopped first, then each denied or held call (every call with
    `every`); or the whole report as JSON."""
    if as_json:
        return json.dumps(report, indent=2, sort_keys=True)
    n, s = report["counts"], report["sessions"]
    total = sum(n.values())
    window = f" since {report['since']}" if report["since"] else ""
    lines = [
        report["disclaimer"],
        f"policy: {report['policy']} ({report['policy_hash']})",
        "",
        "read: " + ("; ".join(f"{a} ({', '.join([v['folder']] if isinstance(v['folder'], str) else v['folder'])}): "
                             f"{v['calls']} call{'s' * (v['calls'] != 1)} in {v['sessions']} "
                             f"session{'s' * (v['sessions'] != 1)}" for a, v in report["agents"].items()) or "nothing"),
        f"{total} tool call{'s' * (total != 1)} in {s} session{'s' * (s != 1)}{window}: Tracekit would have denied "
        f"{n.get('deny', 0)} and held {n.get('ask', 0)} for a person; it would have flagged {n.get('flag', 0)} "
        f"and allowed {n.get('allow', 0)}.",
        "",
        "counts:",
    ]
    for v in ("deny", "ask", "flag", "allow"):
        lines.append(f"  {v}: {n.get(v, 0)}")
    if n.get("ask") and report["span_s"] >= 1:
        rate = f"{report['holds_a_day']:g} a day" if report["holds_a_day"] is not None else \
            f"{n['ask']} in {_wait(report['span_s'])}"
        lines.append(f"  held calls: {rate}. Who answered them, and how fast, is in the signed approval records: "
                     "tracekit report")
    if report["by_rule"]:
        lines.append("")
        lines.append("by rule:")
        for rid, k in sorted(report["by_rule"].items(), key=lambda x: (-x[1], x[0])):
            reason = report["reasons"].get(rid, "")
            lines.append(f"  {rid}: {k}" + (f"  ({reason})" if reason else ""))
            if rid == "TK-SHELL-PARSE":   # each hold's cause, with the cause's own reason (#745)
                causes = ENGINE_REASONS["TK-SHELL-PARSE"].get("causes", {})
                for cause, m in sorted(report["unread_causes"].items(), key=lambda x: (-x[1], x[0])):
                    why = causes.get(cause, {}).get("reason") or ENGINE_REASONS["TK-SHELL-PARSE"]["reason"]
                    lines.append(f"    {cause}: {m}  ({why})")
    lines.append("")
    lines.append(f"skipped malformed lines: {report['skipped_malformed']}")
    if any(report["nested_calls"].values()):
        lines.append(_nested_line(report))
    lines.append(f"unreadable files: {len(report['unreadable'])}")
    shown = [c for c in report["calls"] if every or c["verdict"] in ("deny", "ask")]
    if shown:
        lines.append("")
        lines.append("calls:" if every else "denied and held calls (--all for every call):")
        for c in shown:
            t = c["time"] or "unknown-time"
            extra = f"  text={c['text']!r}" if "text" in c else ""
            lines.append(f"  {c['session']}  {t}  {c['tool']}  {c['verdict']}  rules={','.join(c['rule_ids'])}{extra}")
    # the same counts once more, last, for a newcomer: the rules that stopped a call (of the call's own decision's
    # section, or an engine check, which has none; not a flag that also matched), most first
    stopped = collections.Counter(r for c in report["calls"] if c["verdict"] in ("ask", "deny") for r in c["rule_ids"]
                                  if report["sections"].get(r, c["verdict"]) == c["verdict"])
    window = "week" if report["since"] == "7d" else _days(report["window"][1] - report["window"][0]) \
        if report["since"] else "calls file" if report["calls_file"] else "transcripts"
    agent = next(iter(report["agents"])) if len(report["agents"]) == 1 else None
    init = "tracekit init --dev --v2" + (f" --agent {agent}" if agent in AGENT_NAMES else "")   # claude: init's default
    from . import install   # local: view and tips import audit, so keep this off the module's import path
    live = set(report["agents"]) == {"claude"} and any(install._v2_hooks_in(p) for p in install.user_settings_all())
    last = ("  Tracekit's hooks are installed, so new calls are decided as they run" if live
            else "  to have Tracekit decide these calls as they run: " + (init if shutil.which("tracekit")
                 else f"pip install tracekit-ai, then {init}"))
    lines += ["", f"your agent's {window}: {total:,} tool call{'s' * (total != 1)}; Tracekit would have held "
              f"{n.get('ask', 0):,} and blocked {n.get('deny', 0):,}",
              *(["  top: " + ", ".join(f"{r} {report['reasons'][r]} ({k})" if report["reasons"].get(r) else f"{r} ({k})"
                                       for r, k in sorted(stopped.items(), key=lambda x: (-x[1], x[0]))[:3])]
                if stopped else []),
              last]
    # a transcript the agent wrote can hold control characters: print them as text, as tracekit report does
    return "\n".join(_escaped(line) for line in lines) + "\n"


def _by_day(report: dict) -> list[str]:
    """--share's day or week lines, with --since: the calls by decision for each 24 hours of a window up to 28 days,
    or each 7 days of a longer one (the last may be shorter), numbered from its start, a day or week with none too,
    then those with no time, if any. A number, never a date: without --since there are none, as day 1 would be the
    first call's and say how far back the transcripts go."""
    if report["window"] is None:
        return []
    start, end = report["window"]
    weekly = (end - start) > 28 * 86400
    step = 7 * 86400 if weekly else 86400
    buckets = [collections.Counter() for _ in range(max(1, math.ceil((end - start) / step)))]
    no_time = collections.Counter()
    for c in report["calls"]:
        i = None if c["time"] is None else int((datetime.fromisoformat(c["time"]).timestamp() - start) // step)
        if i is None or i >= 0:   # a call before the window is on no day or week
            (no_time if i is None else buckets[min(i, len(buckets) - 1)])[c["verdict"]] += 1
    header = ("Calls by decision and week (7 days each, week 1 from the window's start):" if weekly
              else "Calls by decision and day (24 hours each, day 1 from the window's start):")
    label = "Week" if weekly else "Day"
    return [header,
            *(f"  {label} {i}: " + _counts({k: b[k] for k in DECISIONS}) for i, b in enumerate(buckets, 1)),
            *["  No time: " + _counts({k: no_time[k] for k in DECISIONS})] * bool(no_time)]


def share(report: dict) -> str:
    """The report's counts alone, for a person to post as a field report (docs/field-reports.md), as tracekit report
    --share gives them: of --since, the window's length and each day's (or week's, over 28 days) calls by decision
    (_by_day); no session, path, policy file, date, time, call or rule description, and no rule id but Tracekit's own
    (report.share_rules). A rule is why its call was decided when its section is the call's decision; an engine check,
    which has no section, is not placed."""
    n, s, secs = report["counts"], report["sessions"], report["sections"]
    by_rule = collections.Counter((c["verdict"], rid, secs[rid] == c["verdict"] if rid in secs else None)
                                  for c in report["calls"] for rid in c["rule_ids"])
    window = _days(report["window"][1] - report["window"][0]) if report["since"] else \
        "the whole calls file" if report["calls_file"] else "every transcript"
    kind = "Claude Code" if set(report["agents"]) == {"claude"} else "coding-agent"
    causes = ENGINE_REASONS["TK-SHELL-PARSE"].get("causes", {})
    lines = [f"Tracekit {__version__} field report (tracekit audit --share): {window}",
             f"{report['disclaimer']}: {s:,} {kind} session{'s' * (s != 1)}",
             f"Tool calls: {sum(n.values()):,}   " + _counts({k: n.get(k, 0) for k in DECISIONS}),
             *_by_day(report),
             *([_nested_line(report)] if any(report["nested_calls"].values()) else []),
             "Calls by decision and rule (one call can match several rules):" + " none" * (not by_rule),
             *share_rules(by_rule),
             # a TK-SHELL-PARSE hold's cause, by name alone and only a name in the engine's own table, anything
             # else (a path, say) as other, so no text of a call leaves the machine (#745); denies first, as
             # share_rules orders its lines
             *[f"  {dec} TK-SHELL-PARSE {cause} {k:,}" for (dec, cause), k in
               sorted(collections.Counter((c["verdict"], c["unread"] if c["unread"] in causes else "other")
                                          for c in report["calls"]
                                          if "unread" in c and "TK-SHELL-PARSE" in c["rule_ids"]).items(),
                      key=lambda x: (-DECISIONS.index(x[0][0]), -x[1], x[0]))]]
    return "\n".join(_escaped(line) for line in lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tracekit audit", description="replay the tool calls in your coding agents' "
                                 "transcripts (" + ", ".join(READERS) + "), or in a calls file any agent's log can be "
                                 "turned into, through the policy and count what it would have held or denied. "
                                 "Read-only, local, and a replay against today's policy, not a signed record.")
    ap.add_argument("root", nargs="?", help="a transcripts' folder: Claude Code's, or --agent's reader's (default: "
                    "every known agent's folder that exists: " + "; ".join(f"{n}: {w}" for n, (_, w, _) in
                                                                          READERS.items()) + ")")
    ap.add_argument("--calls", metavar="FILE", help="read the calls from FILE (- for stdin) instead: one JSON object "
                    'a line, {"tool": ..., "args": {...}}, with "time" and "session" if known')
    ap.add_argument("--agent", type=_agent, choices=sorted({*READERS, *AGENT_NAMES}), help="with --calls, map each "
                    "call's tool names as that agent's hook does (its name as init --agent takes it); with ROOT, read "
                    "it with that agent's reader")
    ap.add_argument("--policy", help="a policy file (default: the dev pack, tracekit/policy2/packs/dev.yaml)")
    ap.add_argument("--since", help="7d, 24h, 30m, or an ISO date or time (UTC unless it says)")
    ap.add_argument("--show", action="store_true", help="also print each call, with secrets redacted")
    ap.add_argument("--all", action="store_true", help="list every call, not only the denied and held ones")
    o = ap.add_mutually_exclusive_group()
    o.add_argument("--json", action="store_true", help="print the report as JSON (every call)")
    o.add_argument("--share", action="store_true", help="print its counts alone, to post as a field report: no "
                                                       "session, path, time or call")
    a = ap.parse_args(argv)
    if a.calls is not None and a.root is not None:
        ap.error("give ROOT or --calls, not both")
    root = os.path.expanduser(a.root) if a.root is not None else None
    where = "; ".join(f"{n}: {w}" for n, (_, w, _) in READERS.items())
    # a calls file is opened once, in audit(): what it can't open, and --agent claude with neither ROOT nor --calls,
    # exit 2 there
    if a.calls is None and a.agent is not None and a.agent not in READERS:   # before ROOT's folder: one can't help
        print(f"tracekit audit: {_no_reader(a.agent)}", file=sys.stderr)
        return 2
    if a.calls is None and root is not None:
        if not os.path.isdir(root):
            print(f"tracekit audit: no such folder: {root} ({where})", file=sys.stderr)
            return 2
    elif a.calls is None and a.agent is None and not any(_defaults(d) for d, _, _ in READERS.values()):
        print(f"tracekit audit: no coding-agent sessions found: looked for {', '.join(READERS)} sessions under "
              f"{os.path.expanduser('~')} and where $CLAUDE_CONFIG_DIR, $CODEX_HOME and the like point. Give a ROOT "
              "folder, or --calls FILE; tracekit audit --help says where each agent keeps them", file=sys.stderr)
        return 2
    try:
        report = audit(root, a.policy, a.since, a.show, agent=a.agent, calls=a.calls)
    except (ValueError, OSError) as e:   # an unreadable --since; a policy file that's missing or doesn't lint
        print(f"tracekit audit: {e}", file=sys.stderr)
        return 2
    sys.stdout.write(share(report) if a.share else format_report(report, as_json=a.json, every=a.all))
    return 0
