"""Codex CLI, Cursor, Gemini CLI, OpenCode, Kilo Code, goose, Qwen Code, Factory Droid, Antigravity CLI, Crush, Devin,
Cline, gptme, OpenHands, GitHub Copilot CLI, CodeBuddy Code, jcode, Kiro CLI and Pi hooks on the v2 signer RPC.

    python -I -m tracekit.integrations.harness_hooks codex|cursor|gemini|opencode|kilo|goose|qwen|droid|antigravity|crush|devin|cline|gptme|openhands|copilot|codebuddy|jcode|kiro|interpreter|pi EVENT
    (wired by `tracekit init --dev --v2 --agent NAME`, or as root by `tracekit init --v2 --user AGENT --agent NAME`)

The command names the harness's hook event it is configured for (as its config file names it: PreToolUse, preToolUse,
BeforeTool, ...) after the harness: with it, a payload that is not a JSON object still blocks a pre-tool call. Without
it (hooks installed before 1.2) the event comes from the payload alone.

Each payload is mapped onto the Claude Code hook's (tracekit.agent_hooks.normalise: session id, tool call id, tool name
through the mapping tables, arguments, pre or post) and handled by the v2 Claude Code hook's core
(tracekit.integrations.claude_code.handle): the same run per session, signer decisions and approvals, fail modes, and
a missing session or tool call id blocks the call. Only the reply differs: each harness's own stdout and exit code.

What the model said (docs/reasoning.md) is recorded before each event is handled, as model_event responses on the
session's stream (tracekit.integrations.said): Codex's reasoning items, messages and tool calls from its rollout,
Gemini CLI's thoughts and text from its chat recording and Qwen Code's from its chat file (the transcript the payload
names; each hook reads the lines written since the session's last one, a resumed session's first from where it ended at
SessionStart), the text of Cursor's afterAgentThought and afterAgentResponse events, and the last_assistant_message of
Crush's TurnEnd event. Each Codex tool call in the rollout is a tool use under its call_id, named as its PreToolUse hook
is decided (agent_hooks.tool) with its arguments `coerced` (Codex rewrites them for the hook), so the model's reasoning
before it is linked to the decision and reconciliation pairs the two; Gemini CLI, Qwen Code, Cursor and Crush name no
call id in what they send here, so theirs is not linked, and their messages are sent `said_only`: the signer reads no
call from them, so it never takes the calls their hooks decide for calls no model asked for. Recording never changes a
hook's answer: a failure prints a line and the hook goes on.
Open Interpreter writes Codex's rollout, read the same way, but its messages are sent `said_only`: in Code
Mode its hooks decide calls under exec-<uuid> ids that no message in its rollout names.
"""
import contextlib
import json
import os
import re
import shlex
import stat
import sys
import time
import urllib.parse
import warnings

from tracekit import agent_hooks, parsers
from tracekit import usage as token_usage
from tracekit.format.canon import event_hash
from tracekit.deploy import files
from tracekit.integrations import claude_code, said
from tracekit.locking import lock_file
from tracekit.signer import rpc_schema

MAX_READ = 1 << 22   # lean: bytes of a transcript one hook reads; the next hook of the session reads on from there
CALLS = 256   # lean: response call ids kept across reads, so a later-read item is no second use; raise it if a turn makes more
SEEN = 4096   # Gemini CLI message ids remembered per session: it writes a message again as its tool calls complete
NO_HOOK = ("write_stdin", "wait")   # Codex tools that fire no PreToolUse (unified_exec/write_stdin.rs:131, code-mode
# wait_handler.rs:216): no decide to link them to


def run(harness, raw, stdout=None, stderr=None, event=None):
    """Handle one hook invocation (`event`: the hook event from the command line, or None). -> exit code. Writes the
    harness's expected stdout."""
    stdout, stderr, begun = stdout or sys.stdout, stderr or sys.stderr, time.monotonic()   # the hook's deadline's start
    try:
        p = json.loads(raw) if raw.strip() else {}
    except (ValueError, RecursionError):   # nested too deep to read
        p = None
    if event and not re.fullmatch(r"[A-Za-z][\w.]*", event):
        # not an event's name: cmd.exe hands a PowerShell tail to the hook as arguments (`PreToolUse;`, under Qwen
        # Code before 0.15.0, which ignores a hook's "shell"). The name it starts with is the installed event, else
        # the payload's own event decides
        lead = re.match(r"[A-Za-z][\w.]*", event)
        event = lead.group() if lead else (p.get("hook_event_name") or harness == "openhands" and p.get("event_type")
                                           if isinstance(p, dict) else None)
    if not isinstance(p, dict) and event:
        pre = event in agent_hooks.PRE
        msg = f"[tracekit] the {event} hook payload is not a JSON object; " + (
            "tool call blocked" if pre else "event not recorded")
        print(msg, file=stderr)
        agent_hooks._reply(harness, stdout, not pre, msg, pre)
        return agent_hooks._exit(harness, 2 if pre else 0, pre)
    p = dict(p, hook_event_name=event) if event else p if isinstance(p, dict) else {}
    is_pre = p.get("hook_event_name") in agent_hooks.PRE or (harness == "goose" and p.get("event") in agent_hooks.PRE) or (
        harness == "openhands" and not p.get("hook_event_name") and p.get("event_type") in agent_hooks.PRE)
    err, q, typed, shown = agent_hooks.Tee(stderr), None, None, {}
    try:
        q = agent_hooks.normalise(harness, p)
        if q is not None or p.get("hook_event_name") in agent_hooks.CURSOR_SAID or (
                harness == "crush" and p.get("hook_event_name") == "TurnEnd"):
            claude_code.AGENT = agent_hooks.AGENT_NAMES[harness]   # a run said() registers is the harness's
            with warnings.catch_warnings():   # a version skew is told once per session (claude_code.handle) instead
                warnings.filterwarnings("ignore", claude_code.SKEW)
                said_since(harness, p, stderr, claude_code.deadline(q and q.get("hook_event_name"), begun))
        typed = agent_hooks.typed_line(harness, p, q) if q is not None and is_pre else None
        if typed and typed[1] != typed[2]:   # also decided as the line a shell there would read it into
            q["tool_input"]["typed_line"] = typed[1]
        if typed:   # (typed into a terminal: with no signer answering, a fragment doesn't run; claude_code._event)
            q["typed_text"] = typed[2]
        reason = agent_hooks._blocked(harness, p, raw, typed and typed[1]) if q is not None and is_pre else None
        if q is None:   # an event Tracekit does not record
            code = 0
        elif reason is not None:   # a call the hook can't decide as it runs: denied before the signer
            print(reason, file=err)
            code = 2
        else:
            claude_code.AGENT = agent_hooks.AGENT_NAMES[harness]
            with contextlib.redirect_stderr(err):
                code = claude_code.handle(q, begun)
                shown = dict(claude_code.OUT)
    except Exception as e:   # never a reason to let the call run
        print(f"[tracekit] {harness} hook error ({type(e).__name__}: {e}); "
              + ("blocking" if is_pre else "event not recorded"), file=err)
        code = 2 if is_pre else 1
    if code and harness in agent_hooks.PAIRED and is_pre and q and q.get("tool_use_id"):   # a blocked call gets no post-tool
        with contextlib.suppress(Exception):   # bookkeeping: never in the way of the answer
            agent_hooks._paired_ids(harness, q["session_id"], None, None, "pre", drop=q["tool_use_id"])
    if typed and not code:
        agent_hooks.keep_typed(*typed)
    agent_hooks._reply(harness, stdout, code == 0, err.getvalue().strip(), is_pre, shown)
    return agent_hooks._exit(harness, code, is_pre)


def said_since(harness, p, stderr, end=None):
    """Record what the model said since the session's last hook (see the module docstring), by the hook's deadline
    `end` (claude_code.deadline). Never raises."""
    if harness in ("droid", "antigravity", "devin", "cline", "gptme", "openhands", "copilot", "codebuddy", "jcode",
                   "kiro", "opencode", "kilo", "goose", "pi"):   # lean: their transcript formats are not read; model text
        # unrecorded
        return
    sid = (p.get("conversation_id") or p.get("session_id") if harness == "cursor" else
           p.get("session_id") or (os.environ.get("GEMINI_SESSION_ID") if harness == "gemini" else None))
    ev, path, model = p.get("hook_event_name"), p.get("transcript_path"), p.get("model")
    if not isinstance(sid, str) or not sid or (
            ev not in agent_hooks.CURSOR_SAID if harness == "cursor" else
            ev != "TurnEnd" or not said.text(p.get("last_assistant_message")) if harness == "crush" else
            not isinstance(path, str) or not path):
        return
    try:
        state = claude_code._state(sid, "said")
        with open(state[:-len(".json")] + ".lock", "a") as lk:   # parallel hooks of a session read the lines once
            lock_file(lk)
            st = claude_code._load(state) or {}
            nested = []
            if harness == "cursor":
                text = p.get("text") if isinstance(p.get("text"), str) else ""
                said_items = [([said.thought(text)] if ev == "afterAgentThought" else said.text(text), model, "unknown",
                               "cursor hook")]
            elif harness == "crush":
                said_items = [(said.text(p["last_assistant_message"]), model, "unknown", "crush hook")]
            else:
                resumed = ev == "SessionStart" and p.get("source") in claude_code.RESUMED
                if resumed:   # earlier history belongs to the earlier run
                    st = {"paths": {path: {"offset": claude_code._end(path), "seen": []}}}
                elif "paths" not in st:   # keep the read position of a session running before the upgrade
                    previous = st.pop("path", None)
                    cursor = {"offset": st.pop("offset", 0), "seen": st.pop("seen", [])}
                    st["paths"] = {previous: cursor} if previous else {}
                cursor = st["paths"].setdefault(path, {"offset": 0, "seen": []})
                lines = _read(path, cursor)
                nested = _nested(lines, cursor["seen"]) if harness == "codex" else []
                if isinstance(model, str) and model:   # SessionEnd's payload names none: the last response is read there
                    cursor["model"] = model[:128]   # what the signed record keeps: the state file stays small
                model = cursor.get("model")
                said_items = ([(items, turn or model, record) for items, turn, record in _responses(lines, cursor)]
                              if harness == "codex" else
                              # Open Interpreter's, Codex's format (0.0.61: native, Code Mode, claude-code)
                              [(items, turn or model, "unknown", "interpreter rollout")
                               for items, turn, _ in _responses(lines, cursor)]
                              if harness == "interpreter" else
                              [(items, m.get("model"), "unknown", "qwen chat") for m, items in _qwen(lines, cursor["seen"])]
                              if harness == "qwen" else
                              [(items, m.get("model"), "google", "gemini chat") for m, items in _gemini(lines, cursor["seen"])])
            if said_items or nested:
                client = claude_code.HookClient(answer_by=end)   # the hook's deadline: the event's own wait follows
                try:
                    # a SessionEnd records into the run it ends, never into a new one
                    s = said.Said(lambda **f: claude_code._run(client, sid, register=ev != "SessionEnd",
                                                               send="model_event", **f), lambda: client.status({}))
                    s.vault.limit = st.get("vault")   # asked once per session, not once per hook process
                    for args in said_items:
                        if harness == "codex":
                            _send(s, *args, stderr)
                        else:   # their messages name no call the hooks decide: none to reconcile against. Open
                            # Interpreter's do, but in Code Mode its hooks decide each call exec's JavaScript makes
                            # under an exec-<uuid> id no message names (0.0.61, recorded): it would read as fabricated
                            s(*args, said_only=True)
                    if harness == "codex":
                        _send_nested(s, nested, cursor.get("turn") or model, stderr)   # the latest turn's model
                    st["vault"] = s.vault.limit
                finally:
                    client.close()
            if harness not in ("cursor", "crush"):
                files.write_json(state, st)
    except Exception as e:   # what the model said goes unrecorded; the hook's answer is unchanged
        # lean: lines read and not sent are not read again, and no gap says so; have the signer write a gap if this
        # happens in practice
        print(f"[tracekit] what the model said was not recorded ({type(e).__name__}: {e})", file=stderr)


def _read(path, st):
    """The JSON objects on the complete lines of the regular file `path` past st["offset"], which moves past them; none
    of anything else."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))   # a FIFO in its place must not block the hook
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return []
        size = os.fstat(fd).st_size
        if size < st["offset"]:
            # lean: a transcript rewritten in place (Gemini CLI's rewind, a resumed session) is read on from its new
            # end, as reading it again would record its lines twice; follow such rewrites line by line if they matter
            st["offset"] = size
        f.seek(st["offset"])
        data = f.read(MAX_READ)
    end = data.rfind(b"\n") + 1 or len(data) * (len(data) == MAX_READ)   # a line longer than MAX_READ is skipped
    st["offset"] += end
    out = []
    for line in data[:end].splitlines():
        try:
            e = json.loads(line)
        except (ValueError, RecursionError):   # not JSON, or nested past what json.loads takes
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


def _responses(lines, cursor):
    """Codex rollout lines (`{"type": "response_item", "payload": <a Responses API item>}`) -> its model's responses as
    (items, model, record): the list of its items in rollout order (reasoning, assistant messages, tool calls), the
    model of the latest `turn_context` line before them, or None, and the payload of the `token_usage_record` line that
    follows them, else None. Any other item (a tool's output, a user or developer message) ends a response; other
    kinds of line don't. Codex writes one record per model call, after its items. The latest turn_context's model is
    kept in cursor["turn"] for the next read."""
    out, cur, now, at = [], [], cursor.get("turn"), None
    for e in lines:
        if e.get("type") == "token_usage_record" and isinstance(e.get("payload"), dict):
            out.append((cur, at if cur else now, e["payload"]))   # no items before it: they were read, and sent, before it
            cur = []
            continue
        item = e.get("payload")
        if not isinstance(item, dict):
            continue
        t = item.get("type")
        if e.get("type") == "turn_context":
            # the first 128 characters, as the signed record keeps: cursor["turn"] is rewritten on every hook
            now = item["model"][:128] if isinstance(item.get("model"), str) and item["model"] else now
        elif e.get("type") != "response_item":
            continue
        elif t == "reasoning" or t == "message" and item.get("role") == "assistant" or str(t).endswith("_call"):
            at = at if cur else now
            cur.append(item)
        elif cur:
            out.append((cur, at, None))
            cur = []
    cursor["turn"] = now
    return out + [(cur, at, None)] * bool(cur)


def _codex_tool(item):
    """Map one Codex rollout call to the tool and arguments its live PreToolUse hook decides.

    The rollout's response_item is the Responses API item returned by the model, not the
    PreToolUse payload Codex makes from it. Build the hook payload Codex would send
    (core/src/tools/registry.rs:150-160, 943-960; exec_command.rs:499-509;
    apply_patch.rs:394-398; mcp.rs:114-131, 449-457) and apply the live hook's
    mapping. Audit decides each call in the form Codex's PreToolUse hook gets it.
    """
    t, name = item.get("type"), str(item.get("name") or "")
    if t == "custom_tool_call" and name == "apply_patch":
        hook, ti = "apply_patch", {"command": item.get("input")}
    elif t == "function_call" and name and name not in NO_HOOK:
        raw = item.get("arguments") if isinstance(item.get("arguments"), str) else ""
        try:
            ti = json.loads(raw) if raw.strip() else {}
        except ValueError:
            ti = raw
        ns = item.get("namespace") or ""
        if not isinstance(ns, str):
            ns = ""
        if name == "exec_command":
            if not isinstance(ti, dict) or not isinstance(ti.get("cmd"), str):   # Codex fires no hook for these
                return None
            hook, ti = "Bash", {"command": ti["cmd"]}
        elif ns.startswith("mcp"):
            hook = ns.rstrip("_") + "__" + name.lstrip("_")
            hook = hook if hook.startswith("mcp__") else "mcp__" + hook
        else:
            hook = name if name == "spawn_agent" else ns + name
    else:
        return None
    return agent_hooks.tool("codex", hook, ti)


# A Codex rollout's `event_msg` line of type `item_completed` holds a TurnItem (codex-rs/protocol/src/protocol.rs
# ItemCompletedEvent, items.rs TurnItem: `type` is the variant's name). Code Mode's nested tool calls are recorded only
# so, never as a response_item. Read from rust-v0.171.0's source, not from a recorded session. The kinds that are no
# tool call; every other (Extension, a dynamic or collaborating agent's call, a kind a later Codex adds) can't be read
_CODEX_NOT_CALLS = frozenset((
    "UserMessage", "FunctionCallOutput", "HookPrompt", "AgentMessage", "Plan", "Reasoning", "WebSearch", "ImageGeneration",
    "EnteredReviewMode", "ExitedReviewMode", "SubAgentActivity", "ContextCompaction"))
_CODEX_SHELLS = frozenset(("bash", "sh", "zsh", "dash", "ksh", "fish"))


def _uri_path(uri):
    """The path of a PathUri (Codex serialises one as a `file:` URI string), or None."""
    parts = urllib.parse.urlsplit(uri) if isinstance(uri, str) else None
    if parts is None or parts.scheme != "file" or not parts.path:
        return None
    path = urllib.parse.unquote(parts.path)
    return path[1:] if re.match(r"/[A-Za-z]:/", path) else path


def _patch_text(changes):
    """The apply_patch text a FileChangeItem's `changes` ({path: {type: add|delete|update, ...}}) amounts to, or None."""
    out = ["*** Begin Patch"]
    for path, change in changes.items():
        kind = change.get("type") if isinstance(change, dict) else None
        if kind == "add" and isinstance(change.get("content"), str):
            out += [f"*** Add File: {path}", *("+" + ln for ln in change["content"].split("\n"))]
        elif kind == "delete":
            out.append(f"*** Delete File: {path}")
        elif kind == "update" and isinstance(change.get("unified_diff"), str):
            out.append(f"*** Update File: {path}")
            if isinstance(change.get("move_path"), str) and change["move_path"]:
                out.append(f"*** Move to: {change['move_path']}")
            out += change["unified_diff"].split("\n")
        else:
            return None
    return "\n".join([*out, "*** End Patch"])


def _codex_nested(item):
    """Map one TurnItem of a rollout's `item_completed` event to the tool and arguments Codex's PreToolUse hook decided
    for it, as `_codex_tool` maps a response_item call: a CommandExecution as exec_command (Bash), a FileChange as
    apply_patch (Edit, every path), a McpToolCall as mcp__<server>__<tool>, an ImageView as view_image (Read). None for
    an item that is no call the hook sees (a user's own shell command, input typed into a running one, a message);
    False for one that may be and can't be read (Extension, a kind this reader doesn't know, a shape that isn't
    Codex's). A call that failed or was declined is still decided: the hook decided it before it ran."""
    kind = item.get("type")
    if kind in _CODEX_NOT_CALLS:
        return None
    if kind == "CommandExecution":
        if item.get("source") in ("user_shell", "unified_exec_interaction"):
            return None
        argv = item.get("command")
        if not isinstance(argv, list) or not argv or not all(isinstance(w, str) for w in argv):
            return False
        text = argv[2] if len(argv) == 3 and os.path.basename(argv[0]) in _CODEX_SHELLS and re.fullmatch(
            r"-\w*c\w*", argv[1]) else shlex.join(argv)
        call = {"type": "function_call", "name": "exec_command", "arguments": json.dumps({"cmd": text})}
    elif kind == "FileChange":
        changes = item.get("changes")
        patch = _patch_text(changes) if isinstance(changes, dict) and changes else None
        if patch is None:
            return False
        call = {"type": "custom_tool_call", "name": "apply_patch", "input": patch}
    elif kind == "McpToolCall":
        server, name = item.get("server"), item.get("tool")
        if not isinstance(server, str) or not isinstance(name, str) or not server or not name:
            return False
        call = {"type": "function_call", "name": name, "namespace": "mcp__" + re.sub(r"[^A-Za-z0-9_-]", "_", server) + "__",
                "arguments": json.dumps(item.get("arguments"), default=str)}
    elif kind == "ImageView":
        path = _uri_path(item.get("path"))
        if path is None:
            return False
        call = {"type": "function_call", "name": "view_image", "arguments": json.dumps({"path": path})}
    else:
        return False
    return _codex_tool(call) or False


def _tool_use(call_id, tool, args):
    # coerced: Codex rewrites the model's arguments for PreToolUse; compare the tool, not args
    return {"id": parsers._id(call_id), "name": tool[:256] or "?", "executed_by": "client",
            "args_source": "coerced", "args_digest": event_hash({"tool": tool, "args": args})}


def _use(item):
    """Describe a Codex call in a model record without exposing its arguments."""
    if not isinstance(item.get("call_id"), str) or not item["call_id"]:
        return None
    mapped = _codex_tool(item)
    return mapped and _tool_use(item["call_id"], *mapped)


def _nested(lines, seen):
    """The calls a Code Mode `exec` made, as tool uses: the exec call fires no hook, each tool its JavaScript calls does,
    under an exec-<uuid> id the rollout names only in that call's item_completed event (_codex_nested). Not those
    that are a response's own call (an MCP call is both), in this read or an earlier one (`seen`)."""
    ids = [p["call_id"] for e in lines if e.get("type") == "response_item" and isinstance(p := e.get("payload"), dict)
           and isinstance(p.get("call_id"), str)]
    own = {*ids, *seen}
    seen[:] = (seen + ids)[-CALLS:]
    out = []
    for e in lines:
        p = e.get("payload")
        item = p.get("item") if e.get("type") == "event_msg" and isinstance(p, dict) and p.get("type") == "item_completed" else None
        try:   # one item that can't be read must not stop the session's recording: the cursor has moved past it
            mapped = _codex_nested(item) if isinstance(item, dict) else None
            if mapped and isinstance(item.get("id"), str) and item["id"] and item["id"] not in own:
                out.append(_tool_use(item["id"], *mapped))
        except (RecursionError, TypeError, ValueError):   # an unhashable type, a path or arguments the encoders refuse
            continue
    return out


def _send(s, items, model, record, stderr):
    """One Codex response as a model_event (said.Said's send and vault): the rollout's items as they are, each call as
    a tool use under its call_id (_use), not as said.Said would read the items. `record`: the response's
    token_usage_record, whose usage (this call's, not the running totals beside it) and response_id are signed. A record
    that comes without items (written after the read that sent them) is signed as an event of its usage alone."""
    body = {"output": items, "source": "codex rollout"}
    try:
        uses = [u for u in map(_use, items) if u]
        record = record or {}
        usage = {k: v for k, v in (token_usage.from_codex(record.get("usage")) or {}).items() if v is not None}
        xid = record.get("response_id")
        if rpc_schema.validate(rpc_schema.ID, xid):   # a bad id is left out: the RPC refuses the whole frame
            xid = None
        if items or usage:
            s.send(provider="openai", model=str(model or "unknown")[:128], phase="response",
                   **({"content_digest": event_hash(body), **s.vault(body)} if items else {}),
                   **({"tool_uses": uses[:128]} if uses else {}), **({"usage": usage} if usage else {}),
                   **({"exchange_id": xid} if xid else {}))
    except Exception as e:
        print(f"[tracekit] a Codex response was not recorded ({type(e).__name__}: {e})", file=stderr)


def _send_nested(s, uses, model, stderr):
    """Code Mode's calls (_nested) as model_events of tool uses alone: nothing said, only what each decision's id links
    to."""
    try:
        for i in range(0, len(uses), 128):   # the RPC's cap
            s.send(provider="openai", model=str(model or "unknown")[:128], phase="response", tool_uses=uses[i:i + 128])
    except Exception as e:
        print(f"[tracekit] a Codex Code Mode call was not recorded ({type(e).__name__}: {e})", file=stderr)


def _gemini(lines, seen):
    """Gemini CLI chat recording lines -> (message, said items) of each of its model's messages not seen before: a
    thought summary per thought ({subject, description}), then its text. Gemini CLI writes a message again as its tool
    calls complete, and queues thoughts until then (chatRecordingService.ts:1097, 1168-1199)."""
    for e in lines:
        if e.get("type") != "gemini" or e.get("id") in seen:
            continue
        thoughts = [t for t in e.get("thoughts") or () if isinstance(t, dict)]
        items = [said.thought(" ".join(x for x in (f"**{t['subject']}**" if t.get("subject") else "",
                                                   str(t.get("description") or "")) if x)) for t in thoughts]
        items += said.text(_parts_text(e.get("content")))
        if items:
            seen[:] = (seen + [e.get("id")])[-SEEN:]
            yield e, items


def _qwen(lines, seen):
    """Qwen Code chat file lines (<project dir>/chats/<session id>.jsonl, as tracekit.audit reads it) -> (record, said
    items) of each of its model's `assistant` records not seen before, by uuid: its thought parts, then its text parts.
    Its functionCall parts are left out."""
    for e in lines:
        msg = e.get("message")
        parts = msg.get("parts") if isinstance(msg, dict) else None
        if e.get("type") != "assistant" or not isinstance(parts, list) or e.get("uuid") in seen:
            continue
        parts = [p for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
        items = [said.thought(p["text"]) for p in parts if p.get("thought")]
        items += said.text("".join(p["text"] for p in parts if not p.get("thought")))
        if items:
            seen[:] = (seen + [e.get("uuid")])[-SEEN:]
            yield e, items


def _parts_text(content):
    """The text of a Gemini CLI message's content (a string, a part or a list of parts)."""
    if isinstance(content, str):
        return content
    parts = content if isinstance(content, list) else [content]
    return "".join(p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)
                   and not p.get("thought"))


def entry(harness=None, event=None):
    harness = harness or (sys.argv[1] if len(sys.argv) > 1 else "")
    if harness not in agent_hooks.HARNESSES:
        print(f"usage: python -m tracekit.integrations.harness_hooks {{{'|'.join(agent_hooks.HARNESSES)}}} [EVENT]; "
              "blocking", file=sys.stderr)
        return 2
    if harness == "cline":
        agent_hooks.cline_cap_wait()
        stdout = agent_hooks.ClineAnswer(event)   # before reading stdin: the whole hook is bounded
        return run(harness, agent_hooks.stdin_text(), stdout=stdout, event=event)
    raw = agent_hooks.stdin_text()
    return run(harness, agent_hooks.jcode_payload(raw) if harness == "jcode" else raw, event=event)


if __name__ == "__main__":
    sys.exit(entry(*sys.argv[1:3]))
