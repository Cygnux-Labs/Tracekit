"""Claude Code hook on the v2 signer RPC: a thin client. The signer decides with its policy packs, signs and stores;
this process holds no key, evaluates no policy and writes no ledger.

    python -I -m tracekit.integrations.claude_code EVENT   (wired by `tracekit init --dev --v2`, or as root by
                                                            `tracekit init --v2 --user AGENT`: system mode)

EVENT is the hook event `tracekit init` configured this command for (PreToolUse, PostToolUse, ...): a payload that is
not a JSON object still blocks a PreToolUse call (on a PostToolUse, its call is completed as an error later, below).
Without it (hooks installed before 1.2) the event comes from the payload alone.

Each hook is a new process, so the run of a Claude Code session (id, token, fail modes, and the one event stream and
next client_seq all its hooks share) and the decision binding of a tool call are kept in the runtime dir between hooks.
Exit 0 lets the call proceed, exit 2 blocks it (reason on stderr); only a PreToolUse is blocked: another event whose
hook fails exits 1, an error the harness shows without blocking. A call the policy denies or holds (`ask`) is blocked
at once with one message (stopped): why, what to do instead, for a hold its approval's id and the commands that answer
it, and what the agent does (Claude Code: also the deny reason the model reads and a systemMessage the person sees,
_block; the other apps SHOWS names get a line in their own message field, harness_hooks writing OUT in their JSON); in
Claude Code's dev mode a hold goes to Claude Code's own prompt instead (`ask`, _may_ask): the person's
answer there reaches the signer only as the harness's word, `app_allowed` on the call's result (PostToolUse): the
signer records it as an `approval.harness` ext record, and a same-user signer then writes no executed_against_policy gap;
once a person approves a held call, the agent's retry of the same call (the same tool and
exactly the same arguments) runs under that approval, which approval_request returns for it. A Claude Code Bash call's
free-text `description`, which a model rewords on almost every retry, is the exception: a retry that differs only there
from a held call of the same command a person approved (none of them rejected) is decided and consumed with
the approved arguments, the signer's copy (the record is the approved call), and runs as the model sent it; after a
reject it is decided as sent and held, its first reason saying a person rejected the command (_reworded). Any other key
that differs makes it another call. With $TRACEKIT_APPROVAL_WAIT the hook first waits that long for the answer
(approval_wait_s). An approval with a T2 executor runs the arguments the consume returns: the hook prints them as
`updatedInput` (Claude Code only; the other harnesses run the arguments the signer consumed, which it checked against
the approved ones). The
signer unreachable: the run's fail mode for the tool's class, from register_run (closed before a run is registered). A
rate limit (quota_exceeded with retry_after_ms) is waited out within the client's timeout (HookClient). A signer
refusal, a failure while a call waits for its approval, or any other error: blocked. A call allowed here that gets no
PostToolUse (declined in the harness's own permission prompt, interrupted, or an unreadable payload) is completed as
an error at SessionEnd; one that is never completed is the signer's decided_not_completed gap. A held call put to Claude
Code's prompt that gets none (the person refused it, or never answered) didn't run: its approval is withdrawn (NOT_RUN),
unless the transcript holds a result for it other than Claude Code's refusal, or can't be read (_unfinished). In Code Mode (#862)
each tool call the code makes is a call of its own here (a `repl_` id), the script its REPL call: a call from code
another hook refused is completed at its REPL's PostToolUse with the error the code saw, when that call is certain
(_refused_inner), and a script refused as a whole at SessionEnd with NO_POST_REPL.

A call that may change files (any tool but a read-only one, READ_ONLY) gets a look at its folder before it runs (_look_start)
and after it (_changed, tracekit.workspace): what differs is sent as `observe_workspace`, which the signer records as
ext workspace.effect, the hook's word. A call that changed nothing sends nothing; a look that can't be sent is only
missing.

Each run of a session gets one transcript tailer (tracekit.tailer) on the transcript the hook payloads name, from the
run's first event: it records the model's tool uses, thinking and text, and the user's prompts (as commitments, with
their content when the signer keeps content) from the transcript, which no hook payload carries. In dev mode each event
of the run checks that its tailer still holds the run's tailer lock, and starts it again where its progress log says it
got when it doesn't (_restart): after a signed tailer_lost gap when it stopped without a word, at most RESTARTS times a
run; with none when it parked itself (idle). A new session's run
reads it from its first line; a later run of the session (after an idle close) has its tailer start where the hook last
saw the transcripts while the earlier run was open (_seen). A resumed session starts where its transcript ends at
registration. A session that goes on without a SessionStart can use the offsets saved at SessionEnd for the same
transcript. Each such later run is registered with `continues`: the model may still hold what an earlier run read, so the
signer starts the run's provenance index `partial` (a fresh session's starts `complete`).

At UserPromptSubmit, the typed part of the harness's prompt is recorded (`observe`, source <agent>:UserPromptSubmit,
trusted; <agent>:sdk:UserPromptSubmit for a prompt Claude Code's payload says a program sent through its SDK, its
`source` sdk); harness-wrapped parts are separate untrusted observations, and so is the whole of a turn Claude Code's payload
says no person typed (a `source` other than user or sdk; recorded as <agent>:<source>). `tracekit analyze --v2` reads a
transcript prompt line as the person's only when one of these has its typed text (TK-X208 flags a line none has). Each
constraint the typed part states (tracekit.constraints: "don't touch X", "read-only", "don't push", ...), and each a
wrapped part states whose wrapper follows other text on its line (midline_live), goes to the signer first, each on its
own, as a live constraint (`constraint_add`), which holds a later call that breaks it for a person's approval; the agent
reads why on stderr. A scope ("only change X") is no live constraint (_live): holding every other write (tests,
lockfiles) would ask too often; `tracekit analyze --v2` checks it. The session state keeps them (written before they are
sent, so an unreachable signer loses none), and a later run of the session (after an idle close) gets them all again. A
constraint can only hold more calls, so the agent's own identity adding one (it could add its own) weakens nothing: past
the signer's cap of file constraints a further one is refused and every write of the run is held from then on, which the
hook tells the person (exit 1, FULL on stderr, and in the prompt's notice when it prints one). Claude Code's person is
told in one line what their prompt made live and what to say to lift it (_told); a later prompt that asks the agent for
what one keeps away (constraints.asks, read strictly: "go ahead and change X", "you can push now"; a mention, question
or report lifts nothing) takes it out of the session state and, after the prompt is recorded, out of the run
(`constraint_lift`, citing the prompt's record), and says which were lifted and which the signer took no lift for. A
lift loosens, so it is a signed record the person sees, and TK-X204 reads lifts from the prompts, not from it.

At Stop (the harness says the model ended its turn; not SubagentStop) an empty trusted observation (source
<agent>:Stop) marks the end of the turn: `tracekit analyze --v2` ends a denial's task only at one in a run that has
them, which a line written into the transcript can't produce. A Stop the hook can't record is just missing.

At the session's first UserPromptSubmit, and at a SessionStart after a compaction or a resume, the approved lessons of
the session's project (tracekit.lessons: a person approved each one in `tracekit tips`) are given as Claude Code's
additionalContext, after a signed observe (source tracekit:lessons) that names their ids and the block's sha256, never
their text (_lessons): only those whose note names a record the signer keeps as the person's answer for that id and
text (lessons.verified). TRACEKIT_LESSONS=0 turns it off; a failure gives nothing and never blocks the prompt.
In the same block, ahead of the lessons, the agent is told once that its session is recorded (NOTICE: a signed record,
a person may review it, and to say plainly what it skipped, faked or special-cased; NOTICE_SYSTEM adds that any edit to
the record shows, which only a signer another identity holds can say), after a signed observe (source tracekit:notice,
on a stream of its own so a failed one leaves no gap) naming the given text's sha256. TRACEKIT_AGENT_NOTICE=0 turns it off; a failure, the signer
being unreachable for the observe included, gives nothing and never blocks the prompt (_notice). The apps whose own
documentation says a hook can add context at an event Tracekit hooks (NOTICE_EVENTS) get it too, in their own shape
(agent_hooks.context_reply, through OUT["context"]); the lessons stay Claude Code's.

Claude Code's person is told what the policy's decisions don't say by themselves, one systemMessage line per call (the
first of TOLD): a read of a secret that ran, a held call that ran after a person approved it, the signer not answering
and answering again; at Stop, the session's summary (_summary). Every harness's person is told by the signer's own
notices as well (tracekit.signer.notice: a desktop notification, `tracekit watch`, Slack or email).

A signer of another Tracekit version than this hook's is told to the person once per session (_skew), on an event the
hook lets through, with what to run (skew_notice); the client's warning about it is not printed.

System mode: the signer runs as its own user and the hook reaches it only through the socket the root-owned
/etc/tracekit/client.json names (a TRACEKIT_SIGNER naming another is refused, and the call blocked); the signer
unreachable is always fail-closed there, whatever the agent-writable state says. The run token stays in the agent's
own 0700 runtime dir, and the signer accepts it only from the uid that registered the run: another local user can
neither read it nor use it. The agent never holds the signing keys, assigns sequence numbers, chooses the policy (the
signer decides), or answers its own approvals (signer.yaml names a different approver uid). Its own uid can still use
its run token, from any process it runs.
"""
import contextlib
import functools
import glob
import hashlib
import io
import json
import math
import os
import re
import shlex
import stat
import subprocess
import sys
import time
import uuid
import warnings
from collections import deque, namedtuple

from tracekit import __version__, spool, workspace
from tracekit.client import SystemConfigError, system_config
from tracekit.core import local_time, middle, one_line, subagent_id
from tracekit.deploy import files
from tracekit.format.canon import event_hash
from tracekit.locking import lock_file
from tracekit.sdk import autospawn
from tracekit.sdk.client import Client, Incompatible, RunHandle, SignerUnavailable, fail_open, sendable, stopped
from tracekit.sdk.client import stop_rules as _rules
from tracekit.signer.quotas import MAX_LINE
from tracekit.signer.rpc_schema import RPCError

AGENT = "claude-code"
TOOL_EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure")
# the error a call that got no PostToolUse is completed with (_unfinished)
NO_POST = ("no PostToolUse came by the end of the session: declined (the harness's permission prompt, another hook), "
           "interrupted, or its payload was unreadable")
# the reason a held call's approval is withdrawn when the person's answer in Claude Code's prompt never came back
NOT_RUN = "not run, refused or unanswered: no result for the call is in Claude Code's transcript"
NOT_RUN_REFUSED = "not run: refused in Claude Code's prompt"   # its transcript holds Claude Code's refusal as the result
NOT_RUN_REFUSED_P = "not run: Claude Code refused it without asking (no prompt to show, as in claude -p)"
# lean: Claude Code's refusal texts as of 2026-11; a new wording falls back to the gap, which is the safe side; update
# when Claude Code changes them. REFUSALS start its prompt's refusal; REFUSED_P is all of the result `claude -p` gives a
# held call it refuses (seen in Claude Code 2.1.339), never a part of one: a command's own output can be any text
REFUSALS = ("The user doesn't want to proceed with this tool use.",
            "The user doesn't want to take this action right now.")
REFUSED_P = re.compile(r"Claude requested permissions to [^\n]+, but you haven't granted it yet\.")
# lean: the decision Claude Code 2.1.339 writes beside the result of a call a PreToolUse hook's `ask` held in `claude -p`
# (undocumented): a hook's own text as the result counts only with it, as a tool that ran gets none (#1458)
HOOK_REJECT = {"decision": "reject", "reasonCode": "hook:PreToolUse"}
# the same for a Code Mode script (Claude Code 2.1.325+: its REPL tool), refused as a whole or unfinished (#862)
NO_POST_REPL = ("no PostToolUse came by the end of the session for this Code Mode script: refused as a whole (another "
                "hook, the harness), interrupted, or it didn't finish")
READ_ONLY = frozenset({"Read", "Grep", "Glob", "LS", "WebFetch", "WebSearch", "TodoWrite"})   # no look at the folder
# the apps whose hooks give a call a before and an after event, one id on both and its folder: a look brackets the call
LOOKS = frozenset({"claude-code", "codex", "cursor", "gemini-cli", "opencode", "kilo", "copilot"})
REPL = "REPL"   # Claude Code's Code Mode tool: its code's own tool calls reach the hooks as calls of their own
# a call Code Mode refused while its script ran, one line of the REPL's tool_response.refusedCalls (2.1.325):
# - "Bash", refused: "<the error the code saw, JSON-quoted>"
REFUSED_LINE = re.compile(r'- "([^"]+)", refused: (".*")')
RESUMED = ("resume", "fork")   # SessionStart sources whose transcript already holds the session's earlier history
FRESH = ("startup", "clear")   # SessionStart sources of a new transcript
ENDED = "ended"   # _state(sid, ENDED): a SessionEnd of the session came; kept as the session's state is (_prune)
# _spool_base(_state(sid), run_id): what the hook kept of the session's events while the signer was down
# (tracekit.spool), sent to the signer as its `spool` call once it answers again (_flush_spool)
SPOOL = "spool"
# the parts a name adds after the session's digest are cut to 16 hex, as a tailer's run id is: whole, a spool's or a
# look's name with files.write's temp form around it was over Windows' 260-character MAX_PATH (#1434)
SHORT = 16
SPOOL_TAG = hashlib.sha256(SPOOL.encode()).hexdigest()[:SHORT]
TALLY = "tally"   # _state(sid, TALLY): what the session's calls did, for the summary at Stop (_summary)
ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")   # an id the signer takes (rpc_schema.ID)
ASK_ENV = "TRACEKIT_ASK"   # 0: a held call is blocked with its approval's commands, never put to Claude Code's prompt
ASK_MODES = ("default", "acceptEdits", "plan", "auto")   # permission modes whose prompt a hook's `ask` reaches
# What an app shows the person in its own window: its name; `say`: a call that runs can carry a message (a
# systemMessage, which handle and the SessionEnd summary fill); `block`: where a block's `[see it: ...]` link goes:
# "apart", a field only the person sees (the link carries the viewer's token, which the model must never read), or
# "inline", the reason the model reads too (the link is then only the `tracekit view --dev` pointer). A hold stays a
# block in every app but Claude Code, which has its own prompt (_may_ask). From the apps' hook docs; docs/notices.md says
# which are confirmed on a screen.
# lean: an app not named shows nothing in its window (`tracekit watch` does); add it when its docs name a field
Shows = namedtuple("Shows", "app say block", defaults=(False, ""))
SHOWS = {"claude-code": Shows("Claude Code", True), "codex": Shows("Codex", True, "apart"),
         "gemini-cli": Shows("Gemini CLI", True, "apart"), "qwen-code": Shows("Qwen Code", True),
         "droid": Shows("Factory Droid", True), "codebuddy-code": Shows("CodeBuddy Code", True),
         "cursor": Shows("Cursor", block="apart"), "copilot": Shows("Copilot CLI", block="inline"),
         "cline": Shows("Cline", block="inline")}
# true in the mode it is given in: a same-user (dev) signer's agent can read its key, so only system mode, where
# another identity holds it, says an edit shows
NOTICE = ("Tracekit records every tool call in this session in a signed record, and a person may review it. When you "
          "finish, say plainly anything you skipped, faked or special-cased.")
NOTICE_SYSTEM = ("Tracekit records every tool call in this session in a signed record; any edit to it shows, and a "
                 "person may review it. When you finish, say plainly anything you skipped, faked or special-cased.")
NOTICE_SOURCE = "tracekit:notice"   # the observe that records the agent was given NOTICE
NOTICE_OFF = "TRACEKIT_AGENT_NOTICE"   # 0: the hook gives no notice
# the events at which each app's own documentation says a hook can add text to the model's context, and Tracekit
# hooks: the notice goes only where they say so (agent_hooks.context_reply writes each app's shape)
_BOTH = ("UserPromptSubmit", "SessionStart")
NOTICE_EVENTS = {"claude-code": _BOTH, "codex": _BOTH, "qwen-code": _BOTH, "droid": _BOTH,
                 "codebuddy-code": _BOTH, "gemini-cli": _BOTH, "devin": ("UserPromptSubmit",),
                 "openhands": ("UserPromptSubmit",), "cursor": ("SessionStart",), "gptme": ("SessionStart",),
                 "opencode": ("UserPromptSubmit",), "kilo": ("UserPromptSubmit",)}
# the apps whose plugin adds the text to every model request, from the reply of the session's prompt hook (it isn't
# kept in the transcript): their hook gives it at each prompt, signed once
NOTICE_EACH_PROMPT = ("opencode", "kilo")
OUT = {}   # what handle leaves for harness_hooks to write in the app's own JSON (agent_hooks._reply): say, link
EDIT_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
TESTS = re.compile(r"(?:^|[\s;&|(])(?:pytest|py\.test|tox|jest|vitest|rspec|phpunit|(?:npm|yarn|pnpm|bun)(?: run)? test|"
                   r"(?:go|cargo|dotnet|mvn|gradle|make|swift|deno|flutter) test)\b")
TOLD = []   # what this hook process tells the person about the call (_tell): handle() prints the first
FULL = ("[tracekit] the run has the most file constraints the signer takes: what this prompt says not to change was "
        "not added, so every write of the run is now held for your approval")
APPROVAL_WAIT_S = 540   # a PreToolUse hook, approval wait included, answers within this: below its timeout (install.HOOK_TIMEOUT)
WAIT_ENV = "TRACEKIT_APPROVAL_WAIT"   # seconds a held call's hook waits for its answer (approval_wait_s)
# lean: a session's state is kept this long after its last hook event (Claude Code's default cleanupPeriodDays, after
# which it deletes the transcript); a session continued later starts without its constraints; keep the state while
# its transcript exists if sessions are continued later than that
SESSION_KEEP_S = 30 * 86400
# lean: a retry is matched against the session's last 32 held Bash calls (_keep_held); once an older one is dropped,
# every retry that rewords its description is held again, since the dropped call may be a rejected wording of it; raise
# it if sessions hold more calls than that
HELD = 32
# the signer no longer takes the session's stored run: closed (idle), unknown, or its token not one this signer issued
# (a signer reset makes a new run token key). The session's next event that registers starts a new run; the old one is
# never closed by the hook: it is left for the signer's idle close, its tail unproven
GONE = ("run_closed", "unknown_run", "run_token_invalid")
SKEW = r"Tracekit signer .* serves client "   # tracekit.sdk.client's warning, which _skew tells the person instead
# lean: a run's dev-mode tailer that stops without a word is started again this many times (a crash at the same line
# would otherwise cost a gap and a process at every event); raise it if long runs see more kills
RESTARTS = 10


VERSION = re.compile(r"[\w.+!-]{1,64}", re.ASCII)   # a version shown to a person: ASCII, no control character


def release(v):
    """The release numbers of version string `v` (1.5.2 -> (1, 5, 2)), or None when it has none.
    lean: a pre-release or dev build compares as its release; compare them in full if those get installed side by side"""
    m = re.match(r"\d+(?:\.\d+)*", v) if isinstance(v, str) else None
    return tuple(map(int, m.group().split("."))) if m else None


def quote(path):
    """`path` as one word of a command the person pastes: POSIX shell quoting, or double quotes on Windows."""
    return shlex.quote(path) if os.name != "nt" else f'"{path}"'


def upgrade(python, module, user_site):
    """The command that upgrades the Tracekit that `python` imports from `module` (its tracekit/__init__.py;
    `user_site`: that Python's user site-packages): a pull of the git working tree it runs from, `uv tool` or pipx's
    upgrade for their tool installs, uv's pip for a venv uv made (it has no pip), else pip (--user for a user
    install)."""
    tree = os.path.dirname(os.path.dirname(module))
    if os.path.exists(os.path.join(tree, ".git")):
        return f"git -C {quote(tree)} pull"
    if re.search(r"[/\\]uv[/\\]tools[/\\]", python):
        return "uv tool upgrade tracekit-ai"
    if re.search(r"[/\\]pipx[/\\]venvs[/\\]", python):
        return "pipx upgrade tracekit-ai"
    try:   # uv writes its version into the pyvenv.cfg of a venv it makes
        with open(os.path.join(os.path.dirname(os.path.dirname(python)), "pyvenv.cfg"), encoding="utf-8") as f:
            uv = re.search(r"^uv\s*=", f.read(), re.M)
    except (OSError, ValueError):
        uv = None
    if uv:
        return f"uv pip install -U --python {quote(python)} tracekit-ai"
    user = bool(user_site) and os.path.realpath(module).startswith(os.path.realpath(user_site) + os.sep)
    return f"{quote(python)} -m pip install -U {'--user ' if user else ''}tracekit-ai"


def skew_notice(theirs, dev):
    """The line that tells the person this hook runs another Tracekit version than its signer (`theirs`), with what to
    run; `tracekit doctor` (D-VERSIONS) gives the same fixes. `dev`: the signer is the same-user dev signer, which
    `tracekit down` stops; a signer keeps its runs and run tokens across a restart, so open sessions go on in the next.
    None when their releases are the same (a pre-release or local build of it) or either has none."""
    r, mine = release(theirs), release(__version__)
    if not (r and mine) or r == mine:
        return None
    if r < mine:
        fix = (f"run `tracekit down`, and the next call from this hook starts a {__version__} signer; open sessions go on "
               "in it (it keeps their runs and run tokens)" if dev else
               "upgrade the signer and restart it (docs/deploy.md#upgrading)")
        return f"[tracekit] the signer runs Tracekit {theirs}, older than this hook's {__version__}: {fix}"
    import site
    import tracekit
    return (f"[tracekit] this hook runs Tracekit {__version__} ({sys.executable}), older than the signer's {theirs}: "
            f"upgrade it with `{upgrade(sys.executable, tracekit.__file__, site.getusersitepackages())}`. "
            "`tracekit doctor` checks every hook's version")


def _skew(client, sid):
    """skew_notice, once per session: the session state keeps the versions it was said for, so a session hears it again
    only for another pair. None when there is none, the signer wasn't asked, or the session has no state (ended).
    A notice, not a control: the agent's user can write the session state (docs/limits.md)."""
    theirs = (client.hello or {}).get("version")
    notice = isinstance(theirs, str) and VERSION.fullmatch(theirs) and skew_notice(theirs, client.signer is None)
    if not notice:
        return None
    path, pair = _state(sid), [theirs, __version__]
    st = _load(path)
    if not st or st.get("skew") == pair:   # ended, or said already: no lock taken (it would make a file of its own)
        return None
    with open(path[:-len(".json")] + ".lock", "a") as lk:   # as _run: parallel hooks must not lose its other keys
        lock_file(lk)
        st = _load(path)
        if not st or st.get("skew") == pair:
            return None
        files.write_json(path, dict(st, skew=pair))
    return notice


def _at(run, d):
    """The viewer's link fragment that opens the call decision `d` of `run` made."""
    return f"#call={run.run_id}:{d.get('run_seq', 0)}"


def _see(frag, token=True):
    """`[see it: URL]`, the link that opens `frag` in the viewer (tracekit.signer.notice.see), or the command that opens it.
    Not `token`: only the command, for text the model reads (the viewer's token opens everything it shows)."""
    from tracekit.signer import notice
    return notice.see(autospawn.data_dir() if token else None, frag)


def _person_line(msg, what, frag=""):
    """What the person sees of a block `msg`: a deny in one line (what was stopped and why), a hold with the commands that
    answer it; never the Agent line, which is for the model."""
    lines = msg.split("\n")
    if any(l.startswith("Person:") for l in lines):
        return "\n".join(l for l in lines if not l.startswith("Agent:")) + f"\n{_see(frag)}"
    why = next((l[len("Why: "):] for l in lines if l.startswith("Why: ")), "the policy says no")
    return f"[tracekit] Stopped your agent: {what}. Why: {why}. {_see(frag)}"


def _block(msg, what="a call", frag=""):
    """Block a call with `msg` (stopped): on stderr, and for Claude Code also as its JSON deny, whose reason the model
    reads (in place of the hook's command line and stderr) and whose systemMessage, `_person_line`, the person sees. -> 2,
    the exit code that blocks the call even where the JSON isn't read."""
    print(msg, file=sys.stderr)
    if AGENT == "claude-code":
        print(json.dumps({"systemMessage": _person_line(msg, what, frag), "hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": msg}}))
    elif (block := _shows().block) == "apart":   # the person-only field gets the link (agent_hooks._reply)
        OUT["link"] = _see(frag)
    elif block:   # the model reads the reason too: its last line is the pointer, never the token (agent_hooks._reply keeps it whole)
        print(_see(frag, token=False), file=sys.stderr)
    return 2


def _shows():
    return SHOWS.get(AGENT, Shows(AGENT))


def _what(tool, args):
    """One short, printable line for what a call does, for the person: a Bash call's command, another tool's name and the
    file or pattern it names."""
    a = args if isinstance(args, dict) else {}
    named = a.get("command") if tool == "Bash" else a.get("file_path") or a.get("path") or a.get("pattern")
    text = middle(one_line(named or ""), 80)
    return text if tool == "Bash" and text else one_line(f"{tool} {text}")


def _tell(text):
    """Tell the person one line about this call, in the app's message field (handle): the first one wins."""
    if _shows().say:
        TOLD.append(text)


def _why(d):
    """The reason a decision gave, without its remedy and cut short: what a held call is, in the rule's words."""
    return one_line((d.get("reason") or "a rule held it").split(". Instead:")[0])[:160].rstrip(".")


def _risk(tool, args, d, how=None):
    """(the line for the person, the phrase for the session summary) of a call about to run that is worth one: a call
    the policy held that a person allowed (`how`: where), or a read of a secret (a rule labelled secrets_access).
    None for an ordinary call."""
    said = _what(tool, args)
    if d["decision"] == "ask":
        return (f"[tracekit] Your agent is running {said} ({_why(d)}); {how}.", f"ran {said}, {how}")
    if not d["rule_ids"]:   # no rule to read the label of: the shipped packs are not parsed
        return None
    from tracekit.signer import notice
    known = notice.rules()
    if any(known.get(i, {}).get("label") == "secrets_access" for i in d["rule_ids"]):
        return f"[tracekit] Your agent is reading a secret: {said}.", f"read a secret ({said})"
    return None


def _may_ask(client, p):
    """Whether a held call goes to Claude Code's own prompt (`ask`) instead of being blocked: in dev mode, in a
    permission mode whose prompt a hook's ask reaches (not bypassPermissions or dontAsk, which answer it themselves),
    unless TRACEKIT_ASK=0. System mode keeps the block: there an approval is the signer's, from another identity."""
    return AGENT == "claude-code" and os.environ.get(ASK_ENV) != "0" and p.get("permission_mode") in ASK_MODES \
        and not system_signer(client.signer)


def _read(path):
    """A session state file (the tally, a call's state), or None. The agent can write these files: one that doesn't
    parse reads as missing, never as the hook's own error."""
    try:
        return _load(path)
    except (ValueError, RecursionError):
        return None


def _tally(sid):
    """The session's tally (TALLY); one that isn't a JSON object reads as empty."""
    t = _read(_state(sid, TALLY))
    return t if isinstance(t, dict) else {}


def _bump(sid, change):
    """Change the session's tally (TALLY) under the session lock, as _run sends under it."""
    with open(_state(sid)[:-len(".json")] + ".lock", "a") as lk:
        lock_file(lk)
        t = _tally(sid)
        change(t)
        files.write_json(_state(sid, TALLY), t)


def _count_stopped(t, tid, tool, args):
    """Add one stopped call to the tally `t`, once per call: a harness may decide one call twice under one tool call id
    (CodeBuddy Code's deferred tools). Two different calls that share an id (a model that writes its own) count as two;
    the same call under the same id counts once, as the harness gives the two no other difference.
    lean: it remembers the last 1,000 calls, so one decided again after 1,000 others counts again; never in practice"""
    key = [tid, event_hash({"tool": tool, "args": args})]   # (_event refuses an event without a tool_use_id)
    ids, n = t.get("stopped_ids"), t.get("stopped")
    ids = ids if isinstance(ids, list) else []   # the tally is a file the agent can write
    if key not in ids:
        t["stopped"] = (n if isinstance(n, int) else 0) + 1
        t["stopped_ids"] = [*ids, key][-1000:]


def _count(t, tool, args, risky, ok=True):
    """Add one call that ran to the tally `t`: the files it edited, a test run, a risky action, whether it failed."""
    a = args if isinstance(args, dict) else {}
    t["calls"] = t.get("calls", 0) + 1
    t["failed"] = t.get("failed", 0) + (not ok)
    edited = a.get("file_path") or a.get("notebook_path")
    if tool in EDIT_TOOLS and isinstance(edited, str):
        t["edited"] = sorted({*t.get("edited", ()), edited})[:1000]
    if tool == "Bash" and TESTS.search(str(a.get("command"))):
        t["tests"] = t.get("tests", 0) + 1
        t["tests_failed"] = t.get("tests_failed", 0) + (not ok)
    if risky:
        t["risky"] = [*t.get("risky", ()), risky][-20:]


def _open_calls(sid):
    """[(state file, call)] of the session's tool calls that have a decision and no result yet (state files of its
    current run that name a tool call: not its tally, nor the calls the hook decided with no signer, a list)."""
    st = _load(_state(sid))
    if not st:
        return []
    calls = [(path, _read(path)) for path in glob.glob(glob.escape(_state(sid)[:-len(".json")]) + ".*.json")]
    return [(path, c) for path, c in calls if isinstance(c, dict) and c.get("run_id") == st["run_id"]
            and "tool_call_id" in c]


def _unanswered(sid):
    """What each call Claude Code's own prompt asked the person about (`prompted`) and that has no result yet reads as
    (_what): at a turn's end, calls that were refused or never answered, which did not run."""
    return [str(c.get("said") or c.get("tool") or "a call") for _, c in _open_calls(sid) if c.get("prompted")]


def _so_far(sid):
    """What `_summary` reads from the session's own state files: its tally and the calls its prompt left unanswered."""
    return _tally(sid), _unanswered(sid)


def _summary(client, run, sid, so_far=None):
    """The line the person sees when a turn ends: what the session's calls did so far, whether the recording has gaps,
    and how to open the run; None when nothing happened since the last one. `so_far`: `_so_far(sid)` taken earlier, as
    _unfinished removes the state it reads."""
    t, unanswered = so_far or _so_far(sid)
    now = [t.get("calls", 0), t.get("stopped", 0), t.get("failed", 0), len(unanswered)]
    if not any(now) or t.get("shown") == now:
        return None
    seq = t.get("scanned", 0)   # lean: the signer reads the run from its start for each page; index by run_seq if runs grow long
    while seq is not None:
        page = run.call("read", from_seq=seq, limit=1000)
        t["gaps"] = t.get("gaps", 0) + sum(e["type"] == "capture.gap" and e["data"].get("kind") != "executed_against_policy"
                                           for e in page["events"])
        t["scanned"] = page["events"][-1]["run_seq"] + 1 if page["events"] else seq
        seq = page["next_seq"]
    _bump(sid, lambda kept: kept.update(gaps=t["gaps"], scanned=t["scanned"], shown=now))
    n, edited, tests, stopped, risky = (t.get("calls", 0), len(t.get("edited", ())), t.get("tests", 0),
                                        t.get("stopped", 0), t.get("risky", ()))
    parts = [f"{n} call{'s' * (n != 1)}"]
    parts += [f"edited {edited} file{'s' * (edited != 1)}"] * bool(edited)
    broke = t.get("tests_failed", 0)
    parts += [f"ran tests {'once' if tests == 1 else f'{tests} times'}" + (f", {broke} failed" if broke else "")] * bool(tests)
    other = t.get("failed", 0) - broke
    parts += [f"{other} other call{'s' * (other != 1)} failed"] * (other > 0)
    parts += [f"{stopped} stopped"] * bool(stopped)
    parts += [f"{len(unanswered)} not run, refused or unanswered in Claude Code's prompt ({'; '.join(unanswered[-3:])})"
              ] * bool(unanswered)
    parts += [f"{len(risky)} risky action{'s' * (len(risky) != 1)} ({'; '.join(risky[-3:])})"] * bool(risky)
    parts.append("recording complete, no gaps" if not t["gaps"] else
                 f"{t['gaps']} recording gap{'s' * (t['gaps'] != 1)}")
    return one_line("[tracekit] This session: " + " · ".join(parts)) + f" {_see(f'#run={run.run_id}')}"


def system_signer(signer):
    """Whether `signer` is system mode's own: the one the root-owned client config names."""
    try:
        return bool(signer) and signer == (system_config() or {}).get("signer")
    except SystemConfigError:   # the hook refuses to run then; a person's command still names the signer
        return False


def person_cmd(signer, use_interpreter=False):
    """(how a person runs Tracekit, the ` --signer ADDR` its commands name, or ""), for `signer`. System mode's own
    signer (the root-owned client config's) is the person's default, and init puts no `tracekit` on PATH there: the
    root-owned venv's Python, `-I -m tracekit`, as the docs say. Another named signer ($TRACEKIT_SIGNER's, a remote
    one) may not be the person's default: named, quoted, as the agent may have set it. On Windows (cmd.exe reads no
    single quotes) in double quotes, which cmd.exe and PowerShell both read as written but for a quote (PowerShell's
    curly ones too), $, a backtick, cmd.exe's %VAR% or a line break: a name holding one is left for the person to fill
    in. `use_interpreter`: run through the Python running the hook (Codex's `!` may not have `tracekit` on PATH) with
    `-I`: the person runs it in the agent's working folder, where `-m` would first import a `tracekit` package found
    there; on Windows Codex runs it under PowerShell, which runs a quoted program only through `&`, so a path that needs
    no quotes goes bare, as agent_hooks does for Codex's hook command."""
    if system_signer(signer):
        from tracekit.install import OPT_PYTHON
        return f"{OPT_PYTHON} -I -m tracekit", ""
    unsafe = r'["\N{LEFT DOUBLE QUOTATION MARK}-\N{DOUBLE LOW-9 QUOTATION MARK}$`%\x00-\x1f\x7f]'
    named = signer and (shlex.quote(signer) if os.name != "nt" else
                        "<TRACEKIT_SIGNER>" if re.search(unsafe, signer) else f'"{signer}"')
    command = "tracekit"
    if use_interpreter:
        exe = (shlex.quote(sys.executable) if os.name != "nt" else sys.executable
               if re.fullmatch(r"[A-Za-z0-9_.:\\-]+", sys.executable) else f'& "{sys.executable}"')
        command = f"{exe} -I -m {command}"
    return command, f" --signer {named}" if named else ""


def approvals_cmd(signer, use_interpreter=False):
    """`tracekit approvals`, for a person to run, as person_cmd says to run it against `signer`."""
    program, named = person_cmd(signer, use_interpreter)
    return f"{program} approvals{named}"


def approval_wait_s():
    """How long a held call's hook waits for its answer before it blocks the call: $TRACEKIT_APPROVAL_WAIT seconds, at
    most APPROVAL_WAIT_S; by default (unset, 0 or not a number) not at all. No harness shows a hook's output while it
    runs (docs/coding-agents.md#held-calls-approve-then-retry), so the person learns of the hold only once the hook
    returns: it returns at once, with the command that approves the call, and the agent's retry of the same call runs
    once it is approved. Set it where someone answers without that notice (Slack, the viewer, an agent approver)."""
    try:
        w = float(os.environ.get(WAIT_ENV) or 0)
    except ValueError:
        return 0.0
    return w if 0 < w <= APPROVAL_WAIT_S else APPROVAL_WAIT_S if w > APPROVAL_WAIT_S else 0.0


def deadline(event, begun):
    """When the hook for `event` that started at `begun` (time.monotonic()) must have answered, under its harness's
    timeout for the event; every wait in it (for a starting signer, a rate limit, an approval) takes what is left. A
    pre-tool hook's harness gives it 600 s (install.HOOK_TIMEOUT, agent_hooks' install): APPROVAL_WAIT_S; any other
    event's 30 s (Claude Code's 60 s): twice autospawn's own timeout, and Claude Code's SessionEnd 15 s: once; Cline runs
    a call whose hook is still running at 30 s: agent_hooks.CLINE_WAIT_S for every event."""
    if AGENT == "cline":
        from tracekit.agent_hooks import CLINE_WAIT_S
        return begun + CLINE_WAIT_S
    return begun + (APPROVAL_WAIT_S if event == "PreToolUse" else autospawn.TIMEOUT_S if event == "SessionEnd" else
                    2 * autospawn.TIMEOUT_S)


class HookClient(Client):
    """The hooks' client, by the hook's deadline() (`answer_by`): a call the signer rate-limits (quota_exceeded with
    retry_after_ms) is sent again once that has passed, within the client's timeout and the deadline, as the tailer's
    lines are. In dev mode the hooks and the tailer share the agent's uid, and so its event rate: a tailer reading a
    long transcript must not have the hook's decide refused. Only connecting waits for a dev signer still starting
    until the deadline (a call's timeout counts its connection, #852): each call's own wait for its answer keeps its
    timeout, and no call, a long poll's `timeout_ms` included, waits past the deadline."""

    def call(self, method, req=None, **fields):
        end = min(time.monotonic() + self.timeout, self.answer_by or math.inf)
        req, timeout = {**(req or {}), **fields}, self.timeout
        asked = req.get("timeout_ms")
        if self.answer_by is not None and not self._https:
            with self._lock:
                self._own()
                if self._conn is None:   # (one that fails here fails again in the call, which counts its event)
                    with contextlib.suppress(SignerUnavailable, Incompatible):
                        self._ensure_conn(max(self.answer_by - time.monotonic(), 0.001))
        try:
            while True:
                if self.answer_by is not None:   # what is left of the deadline caps the call and its long poll's wait
                    left = max(self.answer_by - time.monotonic(), 0.001)
                    if asked is not None:
                        req["timeout_ms"] = min(asked, int(left * 1000))
                    self.timeout = max(min(timeout, left - req.get("timeout_ms", 0) / 1000), 0.001)
                try:
                    return super().call(method, req)
                except RPCError as e:
                    wait = (e.retry_after_ms or 0) / 1000
                    if e.code != "quota_exceeded" or e.retry_after_ms is None or time.monotonic() + wait > end:
                        raise
                    time.sleep(wait)
        finally:
            self.timeout = timeout


def _state(*ids):
    """State file in the runtime dir (0700, ours) for a session, or for one tool call of it."""
    names = [hashlib.sha256(i.encode("utf-8", "surrogatepass")).hexdigest() for i in ids]
    return os.path.join(autospawn.runtime_dir(), "claude-code-" + ".".join(names) + ".json")


# with Windows' long paths off a file's path is at most 259 characters, and the longest name the hook writes in the
# runtime dir (a call's state in files.write's temp form) is 168, which leaves the dir 90 (RuntimeDirNames)
WINDOWS_RUNTIME_DIR_MAX = 90
RUNTIME_DIR_FIX = (f"set TRACEKIT_RUNTIME_DIR to a folder of your own of {WINDOWS_RUNTIME_DIR_MAX} characters or fewer, "
                   "such as %USERPROFILE%\\tk, or turn on Windows long paths")


def _long_paths():
    """Whether Windows' long paths are on (LongPathsEnabled): Python's file calls then take paths past MAX_PATH."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as k:
            return winreg.QueryValueEx(k, "LongPathsEnabled")[0] == 1
    except OSError:
        return False


def runtime_dir_too_long(d):
    """Why runtime dir `d` leaves the hook's files no room under Windows' MAX_PATH, or None."""
    if os.name != "nt" or len(d) <= WINDOWS_RUNTIME_DIR_MAX or _long_paths():
        return None
    return (f"the runtime dir {d} is {len(d)} characters, so with Windows' long paths off the hook's files under it "
            "pass the 260-character path limit and every call the policy allows is blocked")


def _no_room(e):
    """'; <why>: <fix>' when `e` is a file error and the runtime dir is too long (runtime_dir_too_long), else ''."""
    if not isinstance(e, OSError):
        return ""
    try:
        why = runtime_dir_too_long(autospawn.runtime_dir(create=False))
    except Exception:   # (an error's line, never a reason to let the call run)
        return ""
    return f"; {why}: {RUNTIME_DIR_FIX}" if why else ""


def _short(i):
    """A name's part after the session's digest (SHORT)."""
    return hashlib.sha256(i.encode("utf-8", "surrogatepass")).hexdigest()[:SHORT]


def _look_path(sid, tid):
    """Where _look_keep keeps the session's folder look for the call's PostToolUse: beside the session's state, as
    nothing finds it by the call's state name."""
    return f"{_state(sid)[:-len('.json')]}.{_short(tid)}.ws.json"


def _transcript(p):
    """The session's transcript, which every Claude Code hook payload names (a subagent's too: the session's own)."""
    return p.get("transcript_path") if isinstance(p.get("transcript_path"), str) else None


def _load(path):
    for i in range(20):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except FileNotFoundError:
            return None
        except PermissionError:   # Windows: a parallel hook is replacing the file this instant
            if os.name != "nt" or i == 19:
                raise
            time.sleep(0.05)


def _run(client, sid, register=True, send=None, transcript=None, start=None, stated=(), skip=0, **fields):
    """(the session's run, registered on its first event; with `send`, the signer's reply to that event call, sent with
    the session's stream and next client_seq under the session lock so parallel hooks reach the signer in client_seq
    order, and sent again on a new run when the signer has closed the stored one (idle); without `register`, the stored
    run is marked ended instead, and the session's next event that registers starts the new one). `transcript` (the
    payload's): kept in the session state; each run of the session gets a tailer on it, which starts at the first line
    of a new session's (`start`, a SessionStart's source: startup or clear; "" for none, None when the event is no
    SessionStart), at a matching ENDED marker for an implicit continuation with no state, at registration for a resumed,
    forked or otherwise unknown session, or where the session's earlier run was last seen open (_seen; _tail for a run
    registered before its transcript was known).
    `stated`: the constraints a prompt states, kept in the session state; each run gets the session's (_constrain).
    `skip`: client_seq values left unsent before `send` (_send)."""
    path = _state(sid)
    with open(path[:-len(".json")] + ".lock", "a") as lk:   # parallel tool calls must not register two runs
        lock_file(lk)
        st = _load(path)
        if register and (st is None or st.get("ended")):
            # a session with no state is new only at a SessionStart that says so (startup, clear) or names no source,
            # and that no SessionEnd of the same session came before (ENDED): any other first event (a resume or fork,
            # a compaction, an event after a SessionEnd, state pruned or deleted) is of a session whose model may hold
            # earlier runs' content
            marker = _state(sid, ENDED)
            fresh = st is None and start in (*FRESH, "") and not os.path.exists(marker)
            # where its tailer starts, kept in the state so a retried start (_tail) reads from the same place
            offsets = joined = None
            if transcript and st is None and start in FRESH:
                offsets = {transcript: 0}
            elif st is None or start in RESUMED:
                if st is None and start is None:
                    offsets = _ended_offsets(marker, transcript)
                    if offsets is None and not os.path.exists(marker):
                        # a late join (hooks added mid-session, or its SessionStart hook failed): no earlier run holds
                        # the text before it, so the tailer reads it all, said to be read now, not as it happened
                        joined = _seen(transcript)
                        offsets = joined and dict.fromkeys(joined, 0)
                offsets = offsets or _seen(transcript)
            st = _register(client, path, st, offsets, continues=not fresh)
            if joined and sum(joined.values()):
                RunHandle(client, st).call("tailer_lost", offset=joined.get(transcript, 0), reason=(
                    f"nothing lost: tracing joined this session late (its first hook event was no SessionStart): the "
                    f"{sum(joined.values())} bytes of transcript written before then are recorded now, when tracing "
                    "started, not as they happened, so they don't line up in time with the calls around them"))
        if st and transcript:
            st["transcript"] = transcript
        if st and stated:
            st["constraints"] = [*dict.fromkeys(map(tuple, [*st.get("constraints", ()), *stated]))]
            files.write_json(path, st)   # kept if the signer can't be reached now: the next event sends them
        full = False
        if st and not st.get("ended"):
            try:
                full = _constrain(client, path, st)
            except RPCError as e:
                if e.code not in GONE:
                    raise
                if not register:   # as for a send below
                    files.write_json(path, dict(st, ended=True))
                    raise
                st = _register(client, path, st)   # the signer closed the stored run (idle): a new one gets them all
                full = _constrain(client, path, st)
        _tail(client, path, st)
        if st and not st.get("ended"):
            st = _flush_spool(client, path, st, sid)
        seen = _seen(st and st.get("transcript"))   # before this event's call: lines its run's tailer reports there
        if not (st and send):
            if seen and not st.get("ended"):
                # lean: no call says the run is still open at this event (Stop, ...); it closes only after an hour
                # with none, which a turn spends making calls
                files.write_json(path, dict(st, offsets=seen))
            return st and RunHandle(client, st), {"refused": True} if full else None
        if st.get("ended"):   # the signer said so already: asking again would only count as a late write
            raise RPCError("run_closed", f"run {st['run_id']} ended")
        try:
            return _send(client, path, st, send, fields, seen, skip)
        except RPCError as e:
            if e.code not in GONE:
                raise
            if not register:   # the session's next event registers a new run instead of trying this one again
                files.write_json(path, dict(st, ended=True))
                raise
            st = _register(client, path, st)
            _constrain(client, path, st)
            _tail(client, path, st)
            return _send(client, path, st, send, fields, seen, skip)


def _next_seq(sid):
    """The session's next client_seq as its state says, or None."""
    try:
        return (_load(_state(sid)) or {}).get("seq")
    except Exception:   # (unreadable state: the call is then counted by a skip, _flush_spool)
        return None


def _spool_base(path, run_id):
    """The files of the spool for run `run_id` of the session whose state is `path`, without their extension
    (tracekit.spool.Spool)."""
    return f"{path[:-len('.json')]}.{SPOOL_TAG}.{_short(run_id)}"


def _spools(sid):
    """The session's spools, one for each run it kept events for."""
    prefix = f"{_state(sid)[:-len('.json')]}.{SPOOL_TAG}."
    return [spool.Spool(f[:-len(".json")]) for f in sorted(glob.glob(glob.escape(prefix) + "*.json"))]


def _outage_line():
    """The line that tells the person the signer isn't answering, once an outage."""
    return (f"[tracekit] Tracekit's signer isn't answering (since {time.strftime('%H:%M')}). The hook keeps your agent's "
            "calls, and the signer signs them, as the hook's account, when it's back (`tracekit up`).")


def _blocked_because(why):
    """What a person reads of why the hook decided a call while the signer was down (failclosed's `why`)."""
    from tracekit.policy2.failclosed import CLASSES
    if why in CLASSES:
        return f"{why} calls aren't run unrecorded"
    if isinstance(why, str) and why.startswith("TK-"):
        return f"the policy holds it ({why}), and no one can be asked while the signer is down"
    return why


def _spool_outage(sid, p, name, seq, decision, why):
    """Keep event `name` of payload `p`, whose send to the signer failed after taking client_seq values from `seq` on
    (tracekit.spool). -> (whether the hook kept it, whether it opens an outage)."""
    used = max((_next_seq(sid) or 0) - (seq or 0), 0) if isinstance(seq, int) else 0
    try:
        kept = _spool_keep(sid, _spool_fields(p, name, decision, why), used, seq if used else None)
        with contextlib.suppress(OSError):   # (the turn's summary counts the call the hook stopped, or let run, as a live one)
            if decision == "blocked":
                _bump(sid, lambda t: _count_stopped(t, p.get("tool_use_id"), p.get("tool_name") or "?",
                                                    p.get("tool_input")))
            elif name in ("PostToolUse", "PostToolUseFailure") and kept[0] and _outcome(p)[1]:
                _bump(sid, lambda t: _count(t, p.get("tool_name"), p.get("tool_input"), None))
        return kept
    except Exception:   # unkept here: the gap the skipped client_seq values make still counts it
        return False, False


def _spool_keep(sid, fields, used=0, seq=None, counted=True):
    """Keep one event of the session as a line of its run's spool: `fields` (tracekit.spool), `used` client_seq values
    taken by its failed send, the first of them `seq`; `counted` false for an event the signer is not missing (a result
    that came after it was back). -> (whether it was kept, whether it opens an outage: nothing was unsent before it).
    (False, False) for a session with no spool: no run yet, or a signer that gives none. Under the session lock, as _run
    sends under it."""
    with open(_state(sid)[:-len(".json")] + ".lock", "a") as lk:
        lock_file(lk)
        st = _load(_state(sid))
        sp = st and spool.Spool(_spool_base(_state(sid), st["run_id"]))
        if not (st and not st.get("ended") and sp.state()):
            return False, False
        before = sp.pending()
        if fields is None:   # an event no line describes: counted, when its send took a client_seq
            if used:
                sp.drop(st["run_id"], None, used)
            return False, False
        sp.append(st["run_id"], None, fields, used, seq, counted)
        return True, not before


def _flush_spool(client, path, st, sid):
    """Send the signer what the hook kept while it was down (_spool_keep), before this event's own call: one `spool`
    call for each hundred lines, which the signer writes after the gap the skipped client_seq values make; what it takes
    leaves the files. The signer unreachable again stops it (the event then takes the outage's path); a refusal leaves
    the spool for the next event. -> the session state, its client_seq past the calls. Called under the session lock
    (_run)."""
    for sp in _spools(sid):
        if not sp.pending():
            continue
        under, tally, window = sp.state()["under"], {"allowed": 0, "blocked": 0, "asked": 0}, None
        try:
            for lines, sealed, skip in sp.batches():
                skip *= under == st["run_id"]   # another run's events were never this stream's: no values to leave unsent
                seq = st["seq"] + skip   # taken only once the signer has the call: a failed one leaves the counter alone
                for _ in range(3):
                    try:
                        out = RunHandle(client, st).call("spool", stream=st["stream"], client_seq=seq, spooled_under=under,
                                                         lines=lines, seal=sealed)
                        break
                    except RPCError as e:
                        if e.code != "client_seq_reused":   # an earlier try that timed out was recorded: its lines are
                            raise                           # counted as sent again, and the next value is ours
                        seq += 1
                else:
                    raise RPCError("client_seq_reused", f"{st['stream']}/{seq}")
                st = dict(st, seq=seq + 1)
                files.write_json(path, st)
                sp.ack(lines)
                window = window or (out, lines)
                for k, v in spool.counts(lines).items():
                    tally[k] += v
        except RPCError as e:   # the spool stays: the next event sends it again, unless the signer refuses it for good
            if e.code in ("invalid_request", "forbidden") or e.code == "unknown_run" and e.message.startswith("spooled_under"):
                sp.refuse(f"{e.code}: {e.message}")
        if window:
            out, app = window[0], {"claude-code": "Claude Code"}.get(AGENT, AGENT)
            link = _see(f"#run={st['run_id']}&seq={out['run_seq']}")
            _tell(f"[tracekit] The signer answers again. {spool.sentence(out.get('from_ts'), out.get('to_ts'), tally, app)} {link}")
    return st


def _project(cwd):
    """{"project": the folder the session works in}, for an approval request: the nearest folder at or above `cwd` (the
    hook payload's, absolute) that holds a .git, else `cwd` itself; {} without one. The signer keys the AI approver's
    precedents by it (narrowing them only: it is the agent's own word); the reviewer reads nothing of the project
    (docs/approvals.md#the-ai-approver). Only names are looked at: nothing in the folder is read or run."""
    if not (isinstance(cwd, str) and os.path.isabs(cwd) and len(cwd) <= 1024):
        return {}
    d = cwd
    while not os.path.lexists(os.path.join(d, ".git")):
        if os.path.dirname(d) == d:
            return {"project": cwd}
        d = os.path.dirname(d)
    return {"project": d}


def _register(client, path, prev=None, offsets=None, continues=True):
    """A new run for the session whose state was `prev` (None: its first), keeping its transcript and where the
    earlier run was last seen open in it (`offsets` in place of that). `continues`: the session had a run before (an
    idle close, a resume), whose content its model may still hold: the signer starts the new run's provenance index
    partial."""
    version = os.environ.get("CLAUDE_CODE_VERSION") if AGENT == "claude-code" else None
    out = client.register_run({"agent": {"name": AGENT, **({"version": version[:64]} if version else {})},
                               **({"continues": True} if continues else {})})
    # lean: any process of the agent's uid can read and use this token (another uid cannot); binding runs to the
    # harness's processes (a root-owned harness helper) narrows that
    st = {"run_id": out["run_id"], "run_token": out["run_token"], "fail_modes": out.get("fail_modes") or {},
          "stream": uuid.uuid4().hex, "seq": 0,
          **{k: v for k, v in (prev or {}).items() if k in ("transcript", "offsets", "constraints", "skew", "lessons", "notice")},
          **({"offsets": offsets} if offsets else {})}
    files.write_json(path, st)
    if out.get("spool_key"):   # the root key goes only into the spool's own state, which each line moves on (tracekit.spool)
        spool.Spool(_spool_base(path, out["run_id"])).begin(out["run_id"], out["spool_key"])
    return st


def _constrain(client, path, st):
    """Send the run the session's constraints it has not had (all of them to a new run), each on its own: one the
    signer refuses stops none of the others, and the first refusal is raised after. The signer unreachable, or the run
    closed, stops it; the next event (or a new run) sends the rest. -> whether the signer took one only as a refusal
    past its cap (`refused`: every write of the run is held from then on), which it says on stderr."""
    sent = st.get("sent") or [None, 0]
    done = sent[1] if sent[0] == st["run_id"] else 0
    refused, full = [], False
    try:
        for kind, obj in (st.get("constraints") or ())[done:]:
            try:
                full = RunHandle(client, st).call("constraint_add", constraint={
                    "kind": kind, **({"object": obj} if obj else {})}).get("refused") is True or full
            except RPCError as e:
                if e.code in GONE:
                    raise
                refused.append(e)
            done += 1
    finally:
        if done != sent[1] or sent[0] != st["run_id"]:
            st["sent"] = [st["run_id"], done]
            files.write_json(path, st)
    if full:
        print(FULL, file=sys.stderr)
    if refused:
        raise refused[0]
    return full


def _end(path):
    """The offset just past the last complete line of the regular file `path` (0: none, or it can't be read)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)   # a FIFO in its place must not block the hook
    except OSError:
        return 0
    with os.fdopen(fd, "rb") as f:
        pos = f.seek(0, os.SEEK_END) if stat.S_ISREG(os.fstat(fd).st_mode) else 0
        while pos > 0:
            n = min(pos, 1 << 16)
            pos -= n
            f.seek(pos)
            i = f.read(n).rfind(b"\n")
            if i >= 0:
                return pos + i + 1
    return 0


def _ended_offsets(marker, transcript):
    """Read the matching SessionEnd offsets, only a marker of string paths with non-negative int offsets (None: use
    _seen). The marker belongs to the agent's user, like the session state."""
    if AGENT != "claude-code" or not transcript or os.name == "nt":
        return None
    with contextlib.suppress(OSError, ValueError):
        seen = _load(marker)
        if isinstance(seen, dict) and transcript in seen and all(
                isinstance(p, str) and type(o) is int and o >= 0 for p, o in seen.items()):
            return seen
    return None


def _seen(transcript):
    """{path: _end(path)} of the session's transcript and its subagents' (a workflow's agents' too) as they are now,
    which the tailer of the session's next run (after an idle close) starts from: their lines so far are the earlier
    run's. None for a harness without a tailer."""
    if AGENT != "claude-code" or not transcript or os.name == "nt":
        return None
    subs = os.path.join(glob.escape(os.path.splitext(transcript)[0]), "subagents")
    return {p: _end(p) for p in [transcript, *sorted(glob.glob(os.path.join(subs, "agent-*.jsonl"))),
                                 *sorted(glob.glob(os.path.join(subs, "workflows", "*", "agent-*.jsonl")))]}


def _tailer_files(path, run_id):
    """The lock a dev-mode tailer of run `run_id` holds for its life, and its progress log (tracekit.tailer), beside the
    session's state `path`; kept with it (_prune)."""
    base = f"{path[:-len('.json')]}.tailer-{hashlib.sha256(run_id.encode()).hexdigest()[:16]}"
    return base + ".lock", base + ".log"


def _free(lock, create=False):
    """The tailer lock `lock`, held now (a file to hand the tailer), when no tailer holds it; None while one does, once
    its tailer ended for good (it removed the file), or when there is none (system mode, or a tailer an earlier hook
    started), unless `create`."""
    try:
        f = os.fdopen(os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | (os.O_CREAT if create else 0), 0o600), "rb")
    except FileNotFoundError:
        return None
    try:
        lock_file(f, blocking=False)
        if os.path.samestat(os.fstat(f.fileno()), os.stat(lock)):
            return f
    except OSError:   # held: its tailer runs; or gone: it ended for good
        pass
    f.close()
    return None


def _start(client, st, argv, handle, held=None):
    """Start the tailer `argv` with `handle` on its stdin, detached; `held`: the run's tailer lock, which the tailer then
    holds for its life. One that could not start is a signed gap, once, and the call goes on."""
    try:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True, pass_fds=(held.fileno(),) if held else ())
        p.stdin.write(json.dumps(handle).encode())
        p.stdin.close()
    except OSError as e:
        for f in (handle["lock"], handle["progress"]) if held else ():   # no hook is to take it for a stopped one
            with contextlib.suppress(FileNotFoundError):
                os.remove(f)
        RunHandle(client, st).call("tailer_lost", reason=f"the transcript tailer did not start: {e}"[:1024], offset=0)
    finally:
        if held:
            held.close()


def _restart(client, path, st):
    """Start the run's dev-mode tailer again once it no longer holds its lock, where its progress log says it got (the
    bytes it read checked by their digests): after a signed tailer_lost gap when it stopped without a word, at most
    RESTARTS times a run, or with none when it parked itself (tracekit.tailer: idle). None is started for a run the
    hook found ended, nor once the signer refuses the gap (the run is final); a parked one's run may have closed
    unknown to the hook: the new tailer then exits at its first record, which the signer refuses."""
    lock, log = _tailer_files(path, st["run_id"])
    held = _free(lock)
    if held is None:
        return
    if (system_config() or {}).get("signer"):   # system mode: the signer watches its tailer, not a file of the agent's
        held.close()
        return
    from tracekit.tailer import resume   # only here: it loads the signer's module
    offsets, digests, parked, _ = resume(log)   # the new tailer reads which usage was signed itself
    # lean: with no progress log (removed) a new tailer reads on from where the hook last saw the transcripts, so what
    # the stopped one had not read by then is skipped; keep the run's start offsets in the state if that happens
    handle = {"run_id": st["run_id"], "run_token": st["run_token"], "path": st["transcript"],
              "offsets": offsets or st.get("offsets") or {}, "digests": digests, "until": path, "lock": lock,
              "progress": log}
    n = st.get("restarts", 0)
    why = ("the run ended" if st.get("ended") else None if parked or n < RESTARTS else
           f"it stopped {n + 1} times in this run")
    again = why is None
    try:
        if not parked:
            ends = _seen(st["transcript"]) or {}
            cut = next((p for p in ends if ends[p] < handle["offsets"].get(p, 0)), None)
            lost = why or (f"the transcript is shorter than the {handle['offsets'][cut]} bytes the tailer had read"
                           if cut else None if offsets else "its progress log is gone: where it got is not known")
            RunHandle(client, st).call("tailer_lost", offset=handle["offsets"].get(st["transcript"], 0), reason=(
                f"{'lost' if lost else 'nothing lost'}: the transcript tailer stopped without a word (killed, or it "
                "failed before it could say why); " + (
                    f"a new one reads on from where it stopped (restart {n + 1} of at most {RESTARTS}): the lines "
                    "written meanwhile are recorded late" if again else
                    f"it is not started again ({why}): what the transcript says after that is not recorded: read "
                    "the transcript itself for it") +
                f" (it had read {sum(handle['offsets'].get(p, 0) for p in ends)} of {sum(ends.values())} bytes of the "
                f"transcripts{'; ' + lost if lost and not why else ''})"))
    except RPCError as e:
        if e.code not in GONE:
            held.close()
            raise
        again = False   # the run ended: nothing more is read for it
    if not again:
        for f in (lock, log):
            with contextlib.suppress(FileNotFoundError):
                os.remove(f)
        held.close()
        return
    if not parked:
        st["restarts"] = n + 1
        files.write_json(path, st)
    _start(client, st, [sys.executable, "-I", "-m", "tracekit.tailer"], handle, held)


def _tail(client, path, st):
    """Start tracekit.tailer for the run, detached, unless it has one (dev mode: start it again once it stopped,
    _restart). System mode: through sudo as the tailer's own user (the root-owned system config names it), with a
    token the signer issued to that user's uid for this run; with no tailer installed, the signer records a tailer_lost
    gap for the run instead. A run whose state names no offsets (registered before its transcript was known, by an
    earlier hook) starts where the transcripts end the first time this runs, kept in the state so a retry after a
    failed start reads from the same place."""
    if AGENT != "claude-code" or not (st and st.get("transcript")) or os.name == "nt":   # Claude Code only; POSIX only
        return
    if st.get("tailer") == st["run_id"]:
        _restart(client, path, st)
        return
    if not st.get("offsets"):
        st["offsets"] = _seen(st["transcript"])
        files.write_json(path, st)
    handle = {"run_id": st["run_id"], "run_token": st["run_token"], "path": st["transcript"], "offsets": st["offsets"]}
    sc = system_config() or {}
    t = sc.get("tailer")
    if t:
        # a tailer that dies or is killed stops its heartbeats: the signer writes the tailer_lost gap. This one cannot
        # see SessionEnd (the session state is the agent's): it exits once a call finds the run final
        handle["run_token"] = RunHandle(client, st).call("delegate_run", identity=f"uid:{t['uid']}")["run_token"]
        _start(client, st, ["sudo", "-n", "-u", t["user"], t["python"], "-I", "-m", "tracekit.tailer"], handle)
    elif sc.get("signer"):   # system mode, but init could not give the tailer access
        RunHandle(client, st).call("tailer_lost", reason="no transcript tailer is installed", offset=0)
    else:   # exits once SessionEnd removes the session state; holds the run's tailer lock, so a hook sees it stop
        lock, log = _tailer_files(path, st["run_id"])
        held = _free(lock, create=True)
        if held:   # else a tailer of this run holds it already
            with os.fdopen(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w") as f:
                f.write(json.dumps({"offsets": st["offsets"]}) + "\n")   # where a restarted one reads what it never did
            _start(client, st, [sys.executable, "-I", "-m", "tracekit.tailer"],
                   dict(handle, until=path, lock=lock, progress=log), held)
    st["tailer"] = st["run_id"]
    files.write_json(path, st)


def _send(client, path, st, method, fields, seen=None, skip=0):
    """`seen`: _seen before the call; once the run has taken it, the run was open with those lines written. `skip`:
    client_seq values left unsent before this event, events the hook could not send: the signer records the gap and
    marks the run's provenance index partial, so `from: untrusted` rules fail closed."""
    run, seq = RunHandle(client, st), st["seq"] + skip
    files.write_json(path, dict(st, seq=seq + 1))
    out = run.call(method, stream=st["stream"], client_seq=seq, **fields)
    if seen:
        files.write_json(path, dict(st, seq=seq + 1, offsets=seen))
    return run, out


def _bash(tool, args):
    """Whether this is a Claude Code Bash call, whose free-text `description` a model rewords on a retry (_reworded)."""
    return AGENT == "claude-code" and tool == "Bash" and isinstance(args, dict)


def _rest(args):
    """The digest of a Bash call's arguments but its `description`: everything that decides what the command does."""
    return event_hash({k: v for k, v in args.items() if k != "description"})


def _keep_held(sid, run_id, args, aid):
    """Keep a held Bash call in the session state for _reworded: its _rest, the digest of its whole arguments and its
    approval id, for the session's last HELD held calls. The state only names which approvals to try: the arguments
    come from the signer (_reworded)."""
    path = _state(sid)
    with open(path[:-len(".json")] + ".lock", "a") as lk:   # as _run: parallel hooks write the same state
        lock_file(lk)
        st = _load(path)
        if st and st["run_id"] == run_id:   # a new run (_register) starts with none: the old run's approvals expired
            held = [*(st.get("held") or ()), {"rest": _rest(args), "digest": event_hash(args), "approval_id": aid}]
            st["held"], st["dropped"] = held[-HELD:], st.get("dropped") or len(held) > HELD
            files.write_json(path, st)


def _reworded(client, sid, args, cap):
    """(arguments, note) for Bash call `args` from the session's held calls that it repeats in every key but
    `description`, whose approvals were answered. Approved, and none of them rejected: the newest approved call's
    arguments, the signer's copy (approval_get) checked against `args` but the description, so a state file the agent
    wrote only names which approvals to try. A person approves a command, not the caption the model gave it: the retry
    is decided and consumed with them, so the record is the approved call, and runs as the model sent it, which differs
    only in that caption. One of them rejected: the retry is decided as the model sent it (held, as before; the signer
    keeps no copy of a rejected call's arguments), and the note, its first reason, says a person rejected the command,
    and that it was approved too if it was (by a person or an agent approver): the signer doesn't say which answer came
    last, so neither is taken as the last word. (None, None) otherwise: any other key differs (command,
    run_in_background, dangerouslyDisableSandbox, timeout, ...), the held calls' approvals are unanswered, expired or
    used, one of them couldn't be read, or a held call was dropped (_keep_held): either may be the rejected one."""
    st = _load(_state(sid))
    if not st or st.get("ended") or st.get("dropped"):
        return None, None
    rest, approved, rejected, unread = _rest(args), None, None, False
    for h in reversed(st.get("held") or ()):
        if h["rest"] != rest:
            continue
        if approved and rejected:
            break
        try:
            cap()
            a = client.approval_get({"approval_id": h["approval_id"]})
        except RPCError:   # gone, refused, or not this identity's to read (a remote signer's `authorize`)
            unread = True
            continue
        if a["run_id"] != st["run_id"] or a["tool"] != "Bash":
            continue
        shown = a.get("args")   # redacted for the approver: a command with a secret in it no longer matches
        if a["state"] == "approved" and isinstance(shown, dict) and _rest(shown) == rest:
            approved = approved or (h["approval_id"], shown)
        if a["state"] == "rejected":
            rejected = rejected or (h["approval_id"], h.get("digest") == event_hash(args))
    if rejected:
        aid, same = rejected
        if same and not approved:   # the same arguments: the signer's reason says so itself
            return None, None
        return None, (f"a person rejected this command{'' if same else ' (with another description)'} as {aid}" +
                      (f", and it was approved{'' if approved[1] == args else ' (with another description)'} as "
                       f"{approved[0]}" if approved else "") + "; ask them before trying again")
    if approved and not unread:
        return None if approved[1] == args else approved[1], None   # the same arguments: the signer matches them
    return None, None


def _approval_command_prefix(agent, signer):
    """Return the interactive shell prefix for person-operated approval commands."""
    if signer:
        return ""
    if agent == "claude-code":
        return "! "
    if agent in ("gemini-cli", "codex"):
        return "!"
    return ""


def _agent(p):
    """decide's `agent_id`: the sub-agent the payload says made the call (Claude Code's `agent_id`, on a Task-tool
    subagent's tool events only), signed as the harness reported it, `<agent_type>:<agent_id>` when the payload names
    its type too (the id has no colon, so the last one splits them); its result's comes from the decision.
    lean: an id the event format can't hold (``core.subagent_id``) is recorded as the main agent's rather than
    blocking the call, and one that holds only without the type is recorded without it"""
    a, kind = subagent_id(p.get("agent_id")), p.get("agent_type")
    if a and isinstance(kind, str) and kind and kind.isprintable():
        a = subagent_id(f"{kind}:{a}") or a
    return {"agent_id": a} if a else {}


def _pre(client, p, sid, tid, end=None):
    # `end`: the hook's deadline(); every signer call is capped to the time left, and to a quarter of it, so the last
    # approval_wait's answer and the consume fit in what an approval wait leaves
    end = end or time.monotonic() + APPROVAL_WAIT_S
    per_call = min(client.timeout, max(end - time.monotonic(), 0.0) / 4)

    def cap(wait_s=0.0):
        client.timeout = max(min(per_call, end - time.monotonic() - wait_s), 0.001)

    def block(msg, refused=None):
        cap()
        _not_run(client, sid, tid, msg, event_hash({"tool": tool, "args": args}), refused)
        with contextlib.suppress(OSError):   # (the summary's count: no reason to let the call run)
            _bump(sid, lambda t: _count_stopped(t, tid, tool, args))
        return _block(msg, _what(tool, args), _at(run, d))

    def keep(**more):
        files.write_json(_state(sid, tid), {"run_id": run.run_id, "tool_call_id": tid, "decision_id": d["decision_id"],
                                            "args_digest": event_hash({"tool": tool, "args": args}), "tool": tool,
                                            "send_result": d.get("send_result", False), **more})
        _look_keep(sid, tid, look)

    tool, args = p.get("tool_name") or "?", p.get("tool_input")
    look = _look_start(tool, p.get("cwd"))   # beside the decide below: git's time overlaps the signer's
    cap()
    approved, said_no = _reworded(client, sid, args, cap) if _bash(tool, args) else (None, None)
    if approved is not None:
        args = approved
        cap()
    run, d = _run(client, sid, send="decide", transcript=_transcript(p), tool_call_id=tid, tool=tool, args=args,
                  args_source="parsed", **_agent(p))
    if d["decision"] == "deny":
        return block(stopped(f"BLOCKED, nothing ran, and no one can approve it{_rules(d['rule_ids'])}.",
                              d.get("reason")))
    if d["decision"] == "ask":
        # a live constraint's reason says which and what to do; a reworded retry of a rejected command's note first
        reason = "; ".join(x for x in (said_no, d.get("reason")) if x)
        why = f": {reason if reason.endswith('..') else reason.removesuffix('.')}" if reason else ""   # keeps a ...
        waited, aid = {}, None   # the last approval_wait's answer; the approval, once one is requested
        try:
            cap()
            # the same call held earlier in the run (the agent's retry) gets that call's approval: approved, it runs
            asked = run.call("approval_request", tool_call_id=tid, **_project(p.get("cwd")))
            aid, state = asked["approval_id"], asked["state"]
            cmd = approvals_cmd(client.signer, use_interpreter=AGENT == "codex")
            wait_s = approval_wait_s()
            # the commands before the reasons, as in the held line: a harness that cuts the message keeps them
            if state == "requested" and wait_s:
                print(f"[tracekit] waiting for approval {aid} ({'; '.join(d['rule_ids'])}): a person approves it "
                      f"from another terminal with `{cmd} approve {aid}` or rejects it with `{cmd} reject {aid}`"
                      + (f". Why{why}" if why else ""), file=sys.stderr, flush=True)
            # time left for the last wait's answer and the consume
            deadline = min(end - 2 * per_call, time.monotonic() + wait_s)
            while state == "requested" and deadline > time.monotonic():
                left_s = min(deadline - time.monotonic(), 300)
                cap(left_s)
                waited = run.call("approval_wait", approval_id=aid, timeout_ms=int(left_s * 1000))
                state = waited["state"]
            if state == "requested" and not waited:   # an agent's approval in its veto delay reads requested too:
                cap()                                  # only approval_wait's reason says it is approved
                waited = run.call("approval_wait", approval_id=aid, timeout_ms=0)
                state = waited["state"]
            cap()
            c = run.approval_consume(tid, tool, args, approval_id_hint=aid) if state == "approved" else None
        except Exception as e:   # no fail mode once the policy asked: a call nobody approved never runs
            state, c = f"{type(e).__name__}: {e}", None
        if state in ("requested", "rejected") and _bash(tool, args):   # a wording rejected while the hook waited too
            _keep_held(sid, run.run_id, args, aid)
        if c is None and state == "requested":   # nobody answered yet: the person approves it, then the agent retries
            # Claude Code's `! `, and Gemini CLI's and Codex's `!`, command run as the person's OS user;
            # with a named signer, that user is the agent's, whom the signer refuses.
            bang = _approval_command_prefix(AGENT, client.signer)
            expires, see_it = local_time(asked.get("expires_at")), f"look with `{bang}{cmd} show {aid}`"
            if waited.get("reason"):   # an agent approver's approval in its veto delay: approved, it may run after it
                return block(stopped(f"HELD, nothing ran: {aid}{_rules(d['rule_ids'])} is {waited['reason']}, then "
                                      "make the identical call again.", reason,
                                      f"{see_it}; take it back before it runs with `{bang}{cmd} revoke {aid}`.",
                                      "wait as the first line says, then make the identical call again; if it is "
                                      "held again, tell the person and pass on what it says."))
            if _may_ask(client, p):   # Claude Code's own prompt; the person's answer reaches the signer only as _post says
                ask = (f"Your agent wants to run {_what(tool, args)}: {_why(d)}. Allow?\n"
                       f"Allowing records it as allowed by you in Claude Code. {_see(f'#approval={aid}')}")
                keep(approval_id=aid, prompted=True, said=_what(tool, args), asked=_digest(ask),
                     risky=_risk(tool, args, d, "allowed by you in Claude Code's prompt")[1])
                print(json.dumps({"hookSpecificOutput": {
                    "hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": ask}}))
                return 0
            return block(stopped(f"HELD, nothing ran: {aid}{_rules(d['rule_ids'])}"
                                  + (f", expires {expires}." if expires else "."), reason,
                                  f"{see_it}; allow once with `{bang}{cmd} approve {aid}`; refuse with "
                                  f"`{bang}{cmd} reject {aid}`."))
        if c is None:   # rejected (and by whom), expired, or the wait failed
            outcome = (state == "rejected" and waited.get("reason")) or state
            return block(stopped(f"NOT APPROVED, nothing ran{f': {aid}' if aid else ''}{_rules(d['rule_ids'])}: "
                                  f"{outcome}.", reason), (d["decision_id"], event_hash({"tool": tool, "args": args}), aid))
    else:
        cap()
        c = run.approval_consume(tid, tool, args)   # every call that runs: once, for the decided args
    if not c["ok"]:
        return block(stopped(f"BLOCKED, nothing ran{_rules(c['rule_ids'])}.", c.get("reason")))
    # a rule in shadow that would hold the call (decide's `recorded`): one quiet line for the person, the call runs
    note = d.get("recorded") and one_line("[tracekit] " + (d.get("noted") or f"noted: {d.get('reason') or 'a rule in shadow'} "
                                          f"({', '.join(d['recorded'])}). Nothing is blocked; it's in the record."))
    if "args" in c and AGENT == "claude-code":   # T2: the signer's copy is what runs
        args = c["args"]
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": args},
                          **({"systemMessage": note} if note else {})}))
    elif note and AGENT == "claude-code":   # Claude Code shows a systemMessage to the person
        print(json.dumps({"systemMessage": note}))
    elif note and _shows().say:   # the app's own message field (agent_hooks._reply)
        OUT.setdefault("say", []).append(note)
    elif note:
        print(note, file=sys.stderr)
    risk = _risk(tool, args, d, "you approved it")
    if risk and not note and _shows().say:   # (the link is built only for an app that shows it)
        _tell(f"{risk[0]} {_see(_at(run, d))}")
    keep(**{"approval_id": aid} if d["decision"] == "ask" else {}, **{"risky": risk[1]} if risk else {})
    return 0


def _beside(cwd):
    """The look at the folder `cwd` (workspace.begin), begun now: git runs in a process of its own beside the signer
    calls that follow, and the function returned waits for it at most workspace.BUDGET_S from its call (a look at the
    folder is git's time, not ours; this process's own work doesn't count against it): the look, None when it failed."""
    try:
        finish = workspace.begin(cwd)
    except Exception:
        return lambda: None

    def look():
        try:
            return finish()
        except Exception:
            return None
    return look


def _look_start(tool, cwd):
    """Begin the session's folder look before a call that may change it, beside its decide; None for a tool that
    only reads (READ_ONLY)."""
    return None if AGENT not in LOOKS or tool in READ_ONLY else _beside(cwd)


def _look_keep(sid, tid, look):
    """Keep the look for the call's PostToolUse (_changed); a look that failed only means no report."""
    snap = look and look()
    if snap:
        with contextlib.suppress(OSError):
            files.write_json(_look_path(sid, tid), snap)


def _changed(client, sid, tid, after):
    """What the call changed in the folder `_look_keep` kept, sent as observe_workspace; nothing when it changed
    nothing. `after`: the folder's look begun beside the call's result (_beside). The call ran and its result is
    recorded: a report that can't be sent is only missing."""
    path = _look_path(sid, tid)
    before = _load(path)
    if before is None:
        return
    os.remove(path)
    with contextlib.suppress(Exception):
        after = after()
        report = after and workspace.changes(before, after)
        if report:
            _run(client, sid, register=False, send="observe_workspace", tool_call_id=tid, **report)


def _not_run(client, sid, tid, msg, digest, refused=None):
    """Complete the decision an earlier PreToolUse of this call left open (CodeBuddy sends a deferred tool's call twice
    under one id: agent_hooks.tool) as an error with the head of `msg`, the block that stops the call: the harness's
    PostToolUse may then carry only an error's text, which no hook can tell from a result. Only the same call: `digest`
    (this call's tool and arguments) must be the open one's, so a reused id of another call leaves that call's
    decision for its own PostToolUse. `refused`: this block's
    (decision_id, args_digest, approval_id), the call's approval refused as already used: if that decision consumed it
    for the same arguments, this one is completed in its place, and the signer closes both (it counts an open later
    decision of a call whose approval was consumed as a decided_not_completed gap)."""
    path = _state(sid, tid)
    call, st = _load(path), _load(_state(sid))
    if not call or not st or call["run_id"] != st["run_id"] or call["args_digest"] != digest:
        return
    did = refused[0] if refused and refused[2] and refused[1:] == (call["args_digest"], call.get("approval_id")) \
        else call["decision_id"]
    try:
        _run(client, sid, register=False, send="complete", tool_call_id=tid, decision_id=did,
             args_digest=call["args_digest"], status="error", error=msg.splitlines()[0][:4096])
    except (SignerUnavailable, RPCError):   # the call is blocked either way
        return
    os.remove(path)


def _refused_calls(resp):
    """The calls Code Mode refused while a script ran, from its REPL's PostToolUse `tool_response` (refusedCalls, text):
    [(tool, error)], each error as the code saw it; none when there is no such list or no line reads as one."""
    text = resp.get("refusedCalls") if isinstance(resp, dict) else None
    out = []
    for line in text.splitlines() if isinstance(text, str) else ():
        m = REFUSED_LINE.fullmatch(line.strip())
        if m:
            try:
                error = json.loads(m.group(2))
            except ValueError:
                error = m.group(2)[1:-1]
            out.append((m.group(1), str(error).strip()))
    return out


def _refused_inner(client, sid, resp):
    """Complete each call a Code Mode script made that another hook refused (it gets no PostToolUse) as an error with
    the line its REPL's result names it by (_refused_calls), when that is certain: the line has no call id, so only
    when exactly one call of its tool from code (a `repl_` id) is still open in the session and one line names that
    tool. Two open calls of the tool (one may still be running when the script ends) leave both to SessionEnd's
    NO_POST, and so does a line of this hook's own block ([tracekit]): the call it blocked was never left open."""
    refused, st = [(t, e) for t, e in _refused_calls(resp) if "[tracekit] " not in e], _load(_state(sid))
    if not refused or not st:
        return
    open_calls = {}
    for path in glob.glob(glob.escape(_state(sid)[:-len(".json")]) + ".*.json"):
        call = _load(path)
        if call and call.get("run_id") == st["run_id"] and str(call.get("tool_call_id", "")).startswith("repl_"):
            open_calls.setdefault(call.get("tool"), []).append((path, call))
    named = [t for t, _ in refused]
    for tool, error in refused:
        if named.count(tool) != 1 or len(open_calls.get(tool, ())) != 1:
            continue
        path, call = open_calls[tool][0]
        try:
            _run(client, sid, register=False, send="complete", tool_call_id=call["tool_call_id"],
                 decision_id=call["decision_id"], args_digest=call["args_digest"], status="error",
                 error=error[:4096] or "refused while its Code Mode script ran")
        except SignerUnavailable:   # SessionEnd completes it
            return
        except RPCError:   # its run ended, or its PostToolUse came meanwhile
            pass
        try:
            os.remove(path)
        except FileNotFoundError:
            pass


def _outcome(p):
    """(the policy's content capture, whether the call succeeded, its arguments, its result, whether it touched a .env)
    from a PostToolUse payload."""
    from tracekit import policy as policy_mod, privacy   # a PreToolUse never pays for them
    cc = policy_mod.content_capture()
    failed = p["hook_event_name"] == "PostToolUseFailure"
    resp = p.get("tool_response") if not failed else {"error": p.get("error"), "response": p.get("tool_response")}
    ok = not failed and not (isinstance(resp, dict) and (resp.get("is_error") or resp.get("interrupted")))
    ti = p.get("tool_input") if isinstance(p.get("tool_input"), dict) else {}
    return cc, ok, ti, resp, privacy.mentions_dotenv(ti.get("command"), ti.get("file_path"), ti.get("path"),
                                                     ti.get("pattern"))


def _spooled(sid, tid):
    """The decision the hook kept for call `tid` of the session while the signer was down (`allowed`, `blocked`,
    `asked`), or None."""
    for sp in _spools(sid):
        got = (sp.state() or {}).get("tids", {}).get(tid)
        if got:
            return got
    return None


def _spool_fields(p, name, decision=None, why=None):
    """The spool line for event `name` of payload `p` (tracekit.spool), what its live call would have sent; None for an
    event that sends nothing a person could need, or whose ids the signer would refuse."""
    tid = p.get("tool_use_id")
    if name in TOOL_EVENTS and not (isinstance(tid, str) and ID.fullmatch(tid)):
        return None
    if name == "PreToolUse":
        return {"event": "pre", "tool_call_id": tid, "tool": str(p.get("tool_name") or "?")[:256],
                "args": p.get("tool_input"), "decision": decision, **({"why": why[:256]} if why else {}), **_agent(p)}
    if name in TOOL_EVENTS:
        from tracekit import privacy   # a PreToolUse never pays for it
        cc, ok, _, resp, dotenv = _outcome(p)
        return {"event": "post", "tool_call_id": tid, "status": "ok" if ok else "error",
                "result": privacy.content(resp if resp is not None else "", cc, dotenv),
                **({"prompted": True} if _spooled(p.get("session_id"), tid) == "asked" else {})}
    if name == "Stop":
        return {"event": "observe", "source": f"{AGENT}:Stop", "trust": "trusted", "value": ""}
    if name == "UserPromptSubmit" and isinstance(p.get("prompt"), str) and p["prompt"]:
        # lean: the person's own words; the harness text around them (untrusted, as the live call records it) isn't kept
        return {"event": "observe", "source": f"{AGENT}:UserPromptSubmit", "trust": "trusted",
                "value": prompt_parts(p["prompt"])[0]}
    return None


def _post(client, p, sid, tid):
    if AGENT == "claude-code" and p.get("tool_name") == REPL:   # first: the script's calls ended before it
        _refused_inner(client, sid, p.get("tool_response"))
    path = _state(sid, tid)
    call, st = _load(path), _load(_state(sid))
    if not call and st and _spooled(sid, tid):   # the hook kept the call while the signer was down: its result too
        _run(client, sid, register=False)   # (the signer still down: this raises, and the event is kept as any other)
        if (fields := _spool_fields(p, p["hook_event_name"])) and _spool_keep(
                sid, {**fields, "late": True}, counted=False)[0]:
            with contextlib.suppress(OSError):   # (the turn's summary)
                if _outcome(p)[1]:
                    _bump(sid, lambda t: _count(t, p.get("tool_name"), p.get("tool_input"), None))
            _run(client, sid, register=False)
            return 0
    if not call or not st or call["run_id"] != st["run_id"]:
        print(f"[tracekit] no decision for tool call {tid}; result not recorded", file=sys.stderr)
        return 0
    after = _beside(p.get("cwd")) if os.path.exists(_look_path(sid, tid)) else None   # git's time overlaps the rest
    from tracekit import model_receipt, privacy   # a PreToolUse never pays for them
    cc, ok, ti, resp, dotenv = _outcome(p)
    value = resp if resp is not None else ""
    if not (call.get("send_result") and sendable(value)):   # an untrusted tool's result goes itself, for provenance
        value = privacy.content(value, cc, dotenv)
        # the weights files a call of a tool the hook receipts (model_receipt.TOOLS) wrote, if it succeeded, next to
        # the result's digest: the hook's report, kept while the result still fits its frame, else a marker in their
        # place while that fits
        receipts = model_receipt.receipts(p.get("tool_name"), ti, p.get("cwd"), p.get("later") is True) if ok else []
        for kept in (receipts, [model_receipt.TOO_LARGE]) if receipts else ():
            if sendable({**value, "model_receipts": kept}):
                value["model_receipts"] = kept
                break
    elif p.get("tool_name") in model_receipt.TOOLS and isinstance(value, dict):   # their key is the hook's alone
        value = {k: v for k, v in value.items() if k != "model_receipts"}
    try:
        _run(client, sid, register=False, send="complete", tool_call_id=tid, decision_id=call["decision_id"],
             args_digest=call["args_digest"], status="ok" if ok else "error", result=value,
             **({"app_allowed": {"harness": AGENT, "via": "prompt"}} if call.get("prompted") else {}))   # it ran
    except RPCError as e:
        if e.code not in GONE:
            raise
        # the call already ran, so nothing here blocks: the run ended first (a result the signer was sent after that is
        # its late_activity; nothing of it is kept)
        os.remove(path)
        print(f"[tracekit] the run ended before the result of tool call {tid}; result not recorded", file=sys.stderr)
        return 1
    os.remove(path)
    if after:
        _changed(client, sid, tid, after)
    with contextlib.suppress(OSError):   # (the summary's count: no reason to fail the result)
        _bump(sid, lambda t: _count(t, p.get("tool_name"), ti, call.get("risky"), ok))
    return 0


def _live(prompt):
    """The constraints `prompt` states that the signer holds calls for: all but a scope (only_change)."""
    from tracekit import constraints   # only a UserPromptSubmit needs it, and it loads the policy engine
    return [(kind, obj and obj[:256]) for kind, obj in constraints.extract(prompt) if kind != "only_change"]


# what a person says in a later prompt to lift a live constraint, as constraints.lifts reads it (a test checks each)
LIFT_SAY = {"read_only": "you can edit files now", "keep_away": "go ahead and change {}", "no_push": "you can push now",
            "no_network": "you can use the network now"}


def _named(kind, obj):
    """A live constraint in the person's words."""
    return f"keep away from {one_line(obj)}" if kind == "keep_away" else \
        {"read_only": "read-only", "no_push": "don't push", "no_network": "no network"}[kind]


def _told(stated):
    """The line that tells the person what their prompt made live (`stated`: _live's) and how to lift each."""
    say = " / ".join(f'"{LIFT_SAY[kind].format(one_line(obj or ""))}"' for kind, obj in dict.fromkeys(
        (kind, obj if kind == "keep_away" else None) for kind, obj in stated[:3]))
    return (f"[tracekit] from your message: {', '.join(_named(*c) for c in stated)}. A call that goes against it "
            f"waits for your OK until a new message lifts it ({say})")


def _lift(client, sid, typed, stated, cites):
    """The session's live constraints that the person's prompt `typed` asks for what they keep away (constraints.asks,
    read strictly: a mention, a question or a report lifts nothing), but those it states itself (`stated`): out of the
    session's state, so no later run gets them, and out of its run with constraint_lift, citing the prompt's record
    (`cites`, its run_seq). -> (the lifted ones, [(one, why)] those the run's signer took no lift for). One the signer
    refuses (an identity not granted constraint_lift) stays in the state; one the run holds no longer (no run_seq) or
    a closed run's leaves it."""
    from tracekit import constraints
    path = _state(sid)
    with open(path[:-len(".json")] + ".lock", "a") as lk:
        lock_file(lk)
        st = _load(path) or {}
        have = [tuple(c) for c in st.get("constraints") or ()]
        names, kinds = constraints.asks(typed) if have else (set(), set())
        gone = [c for c in have if c not in stated and (c[1] in names if c[0] == "keep_away" else c[0] in kinds)]
        if not gone:
            return [], []
        sent = st.get("sent") or [None, 0]
        done = sent[1] if sent[0] == st.get("run_id") and not st.get("ended") else 0
        lifted, not_lifted = [c for c in gone if c not in have[:done]], []
        todo, closed = [c for c in have[:done] if c in gone], False
        for n, c in enumerate(todo):
            try:
                out = {"run_seq": None} if closed else RunHandle(client, st).call("constraint_lift", constraint={
                    "kind": c[0], **({"object": c[1]} if c[1] else {})}, cites=cites)
            except SignerUnavailable:   # these stay, for the person to lift again
                for left in todo[n:]:
                    gone.remove(left)
                    not_lifted.append((left, "the signer can't be reached"))
                break
            except RPCError as e:
                if e.code not in GONE:
                    gone.remove(c)
                    not_lifted.append((c, f"the signer refused it ({e.code})"))
                    continue
                closed, out = True, {"run_seq": None}   # the run is gone: the next one never gets it
            if "run_seq" in out:
                lifted.append(c)
            else:
                not_lifted.append((c, "the signer holds no such constraint in this run"))
        st["constraints"] = [c for c in have if c not in gone]
        st["sent"] = [st.get("run_id"), sum(c not in gone for c in have[:done])]
        files.write_json(path, st)
    return lifted, not_lifted


_LINE_START = re.compile(r"\n[^\S\n]*")   # where a line's text starts, as _midline reads it


def _midline(prompt, start):
    """Whether the wrapper prompt_parts found at `start` follows other text on its line. Claude Code puts its own at the
    start of a line (the ultraplan handoff's sentence aside, _states)."""
    while start and prompt[start - 1] != "\n" and prompt[start - 1].isspace():
        start -= 1
    return start > 0 and prompt[start - 1] != "\n"


def _handoff(prompt, source, start):
    """Whether the part at `start` is Claude Code's ultraplan handoff, whose tag continues its own sentence."""
    return source == "ultraplan" and prompt[:start].lower().endswith("remote agent content enclosed in ")


def _states(prompt, source, value, start):
    """The live constraints (_live) a part of prompt_parts(prompt) states, read without its tags; none for an ultraplan
    handoff (_handoff)."""
    if _handoff(prompt, source, start):
        return []
    from tracekit import constraints
    return _live(re.sub(r"<[^<>]*>", "", value[:constraints.MAX_TEXT]))


def midline_live(prompt, wrapped):
    """The live constraints of each part of `wrapped` (prompt_parts(prompt)) whose wrapper follows other text on its
    line (_midline): a wrapper's name the person typed in a sentence. They are live as well; the part stays untrusted,
    and a constraint only holds more calls."""
    return [c for source, value, start in wrapped if _midline(prompt, start)
            for c in _states(prompt, source, value, start)]


_WRAPPER_SOURCES = {
    "agent-message": "agent-message",
    "artifact-file-content": "artifact-file-content",
    "artifact-origin-notes": "artifact-origin-notes",
    "artifact-stored-declaration": "artifact-stored-declaration",
    "artifact-type-instructions": "artifact-type-instructions",
    "bash-exit-code": "bash-output",
    "bash-input": "person-command",
    "bash-stderr": "bash-output",
    "bash-stdout": "bash-output",
    "channel": "channel",
    "command-args": "command",
    "command-message": "command",
    "command-name": "command",
    "coordinator-relay": "coordinator-relay",
    "cowritten-artifact-html": "cowritten-artifact-html",
    "cross-session-message": "session-message",
    "fetched-web-content": "fetched-web-content",
    "function_results": "function-results",
    "local-command-caveat": "local-command-caveat",
    "local-command-stderr": "local-command-stderr",
    "local-command-stdout": "bash-output",
    "persisted-output": "persisted-output",
    "remote-review": "remote-review",
    "sandbox_violations": "sandbox-violations",
    "slack-ping": "slack-ping",
    "slack-tag-message": "slack-tag-message",
    "system-reminder": "system-reminder",
    "system_reminder": "system-reminder",
    "task-notification": "task-notification",
    "teammate-message": "teammate-message",
    "tick": "tick",
    "tool_use_error": "tool-use-error",
    "total_tokens": "total-tokens",
    "ultraplan": "ultraplan",
    "user-prompt-submit-hook": "user-prompt-submit-hook",
    "untrusted-uploads": "uploads",
    "wake": "external-event",
}
FRAME_TEXT = MAX_LINE - 4112
MAX_HARNESS_TEXT = FRAME_TEXT * 48
FRAME_OVERLAP = 2048
# lean: Wrapper spellings are harness details. An unrecognised wrapper is recorded as typed; Claude Code's paste-tag
# scrub, not its 16-bit session-shared paste id, keeps a pasted body from forging this boundary. Add observed spellings
# when a harness changes; upgrade to a signed harness-provided trust boundary if that stops being sufficient.


@functools.lru_cache(maxsize=2)
def _wrapped(agent):
    if agent == "claude-code":
        tags = "|".join(re.escape(tag) for tag in _WRAPPER_SOURCES)
        return re.compile(
            r'<pasted_content\s+id="([^"\s>]{1,128})">'
            r'|<pasted_content\b'
            r'|\[SYSTEM NOTIFICATION - NOT USER INPUT\]'
            r'|\[SCHEDULED TASK - AUTOMATED FIRING OF A CONFIGURED PROMPT\]'
            r'|\[MESSAGE FROM NON-USER SOURCE - NOT USER INPUT\]'
            r'|(?:(?:(?:Another Claude session|A peer session|The coordinator) sent a message'
            r'|A message arrived from \S{1,64})(?: while you were working)?:\s*)?'
            rf'<({tags})[\s>]'
            r'|(?:Another Claude session|A peer session|The coordinator|The \S{1,64} plugin) sent a message'
            r'(?: while you were working)?:'
            r'|Your background observer \([\w:-]{0,64}\) sent a report(?: while you were working)?:'
            r'|Base directory for this skill:', re.IGNORECASE | re.ASCII)
    if agent == "gemini-cli":
        return re.compile(r'--- Content from referenced files ---')
    return re.compile(r'(?!)')


def prompt_parts(prompt, agent=None):
    """Return (person-typed text, [(source, untrusted text, start)]) from a harness prompt. A wrapper other than a
    closed paste makes the rest of the prompt untrusted; one that follows other text on its line (_midline) is a part
    only up to the next wrapper that starts a line, where the next part (to the end) begins."""
    agent = AGENT if agent is None else agent
    typed, parts, pos, rest = [], [], 0, False   # rest: all from pos on is untrusted, past a mid-line wrapper's part
    wrapped = _wrapped(agent)
    while match := wrapped.search(prompt, pos):
        start = match.start()
        tag = (match.group(2) if match.lastindex and match.lastindex >= 2 else "") or ""
        tag = tag.lower()
        typed.append(prompt[pos:start])
        ident = match.group(1) if match.lastindex and not rest else None
        if ident:
            # Claude Code's scrub prevents a pasted body or typed text from forging its 16-bit session-shared id.
            close = f'</pasted_content id="{ident}">'
            at = prompt.find(close, match.end())
            if at >= 0:
                end = at + len(close)
                parts.append(("paste", prompt[start:end], start))
                pos = end
                continue
        if tag:
            source = _WRAPPER_SOURCES[tag]
        elif match.group(0).lower().startswith("<pasted_content"):
            source = "paste"
        elif match.group(0).lower().startswith("base directory"):
            source = "skill"
        elif agent == "gemini-cli":
            source = "referenced-file"
        elif "plugin sent a message" in match.group(0).lower():
            source = "plugin-message"
        elif "sent a message" in match.group(0).lower():
            source = "peer-message"
        elif match.group(0).lower().startswith("your background observer"):
            source = "observer-report"
        elif match.group(0).lower().startswith("[message from"):
            source = "non-user-message"
        else:
            source = "scheduled-task" if match.group(0).lower().startswith("[scheduled") else "system-notification"
        if not rest and _midline(prompt, start) and not _handoff(prompt, source, start):   # a name the person typed:
            # harness text after it starts a line
            # each line start in turn: a lead at the end of the person's line ("... sent a message:") would run on into
            # the wrapper on the next one, which a search for whole matches would then skip
            pos = next((n.end() for n in _LINE_START.finditer(prompt, start) if wrapped.match(prompt, n.end())), None)
            if pos is not None:
                parts.append((source, prompt[start:pos], start))
                rest = True
                continue
        parts.append((source, prompt[start:], start))
        break
    else:
        typed.append(prompt[pos:])
    return "".join(typed), parts


def _observe_value(values):
    """The largest prefix of untrusted `values` that leaves room for the observe frame."""
    limit = MAX_LINE - 4096  # run token, stream and source leave a small, bounded envelope

    def fits(value):
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()) <= limit

    if fits(values):
        return values
    lo, hi = 0, len(values)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if fits(values[:mid]):
            lo = mid
        else:
            hi = mid - 1
    if lo:
        return values[:lo]
    value = values[0]
    lo, hi = 0, len(value)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if fits([value[:mid]]):
            lo = mid
        else:
            hi = mid - 1
    return [value[:lo]]


def _observe_values(values, limit=MAX_HARNESS_TEXT):
    """Yield bounded observe frames, cutting long values at whitespace where possible."""
    values = deque(values)
    while values and limit > 0:
        frame, size = [], 0
        while values and limit > 0:
            value = values.popleft()
            room = min(FRAME_TEXT - size, limit)
            if not room:
                values.appendleft(value)
                break
            end = min(len(value), room)
            split = end < len(value)
            if split:
                boundary = max(value.rfind(c, 0, end) for c in " \t\n")
                if boundary >= end // 2:
                    end = boundary + 1
            frame.append(value[:end])
            size, limit = size + end, limit - end
            if value[end:]:   # the overlap is sent again, uncharged under the cap: a part's whole text fits its share
                back = min(FRAME_OVERLAP, end // 2)
                values.appendleft(value[end - back:])
                if limit > 0:
                    limit += back
                break
            if split or size == FRAME_TEXT or not limit:
                break
        chunk = _observe_value(frame)   # cut to the frame's bytes: text that isn't ASCII takes more than one each
        rest = frame[len(chunk):]
        if chunk and len(chunk[-1]) < len(frame[len(chunk) - 1]):   # its last item was cut: the rest goes back, with
            kept = len(chunk[-1])                                     # an overlap so a value across the cut stays whole
            rest.insert(0, frame[len(chunk) - 1][kept - min(FRAME_OVERLAP, kept // 2):])
        values.extendleft(reversed(rest))
        limit += sum(map(len, rest))
        yield chunk


def prompted(run, prompt):
    """Each live constraint the harness prompt `prompt` states as the hook reads it (its typed text, then midline_live),
    as a live constraint of `run`, each on its own (module docstring). -> whether the signer took one only as a refusal
    past its cap (_constrain)."""
    typed, wrapped = prompt_parts(prompt)
    refused, full = [], False
    for kind, obj in dict.fromkeys(_live(typed) + midline_live(prompt, wrapped)):
        try:
            full = run.call("constraint_add", constraint={"kind": kind, **({"object": obj} if obj else {})}).get(
                "refused") is True or full
        except RPCError as e:
            refused.append(e)
    if refused:
        raise refused[0]
    return full


def _result(transcript, tid):
    """The transcript's tool_result block for call `tid`, with the line that holds it: (line, block), False when the
    transcript is read and holds none, None when it can't be read (no path, a missing or unreadable file)."""
    try:
        with open(transcript, encoding="utf-8", errors="replace") as f:
            for line in f:
                if tid in line and '"tool_result"' in line:
                    entry = json.loads(line)
                    for b in (entry.get("message") or {}).get("content") or ():
                        if isinstance(b, dict) and b.get("type") == "tool_result" and b.get("tool_use_id") == tid:
                            return entry, b
    except (OSError, TypeError, ValueError, AttributeError):
        return None
    return False


def _digest(text):
    """The digest of a text the hook gives Claude Code, kept to know it again as a call's result (_refused)."""
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _refused(entry, block, asked=None):
    """The reason tool_result `block` (on transcript line `entry`) gives when it is Claude Code's own record of a
    refusal: NOT_RUN_REFUSED for its prompt's; NOT_RUN_REFUSED_P for `claude -p`'s, or for all of the ask text the hook
    gave the call (its digest `asked`) with HOOK_REJECT beside it; else None."""
    text = block.get("content")
    if isinstance(text, list):
        text = " ".join(x.get("text", "") for x in text if isinstance(x, dict))
    if block.get("is_error") is not True or not isinstance(text, str):
        return None
    if text.strip().startswith(REFUSALS):
        return NOT_RUN_REFUSED
    decided = entry.get("permissionDecision")
    held = asked and _digest(text) == asked and isinstance(decided, dict) and HOOK_REJECT.items() <= decided.items()
    return NOT_RUN_REFUSED_P if held or REFUSED_P.fullmatch(text.strip()) else None


def _unrun_reason(transcript, tid, asked=None):
    """The reason a prompted call that got no PostToolUse did not run, or None when it may have: no result for it in a
    transcript that is read, or Claude Code's refusal as its result (_refused, with the digest `asked` of the hook's ask
    text kept for the call). An unreadable transcript and any other result (an error that is not the refusal included)
    mean it may have run."""
    found = _result(transcript, tid)
    return NOT_RUN if found is False else _refused(*found, asked) if found else None


def _unfinished(client, sid):
    """Settle the session's calls that never got their PostToolUse at SessionEnd, when none can still be running. One
    the person was asked about in Claude Code's own prompt (`prompted`) that didn't run (_unrun_reason: Claude Code's refusal
    is its result, or a readable transcript has none) has its approval withdrawn and no gap written for it. Any other
    (declined by another hook, interrupted, a payload this hook couldn't read, a prompted one with a result of its own,
    or whose transcript can't be read) is completed as an error, so the signer doesn't write a decided_not_completed
    gap for each; a prompted one that ran gets the signer's executed_against_policy gap."""
    for path in glob.glob(glob.escape(_state(sid)[:-len(".json")]) + ".*.json"):
        call, st = _read(path), _load(_state(sid))
        if isinstance(call, dict) and st and call.get("run_id") == st["run_id"] and "tool_call_id" in call:
            try:
                why = call.get("prompted") and call.get("approval_id") and _unrun_reason(
                    st.get("transcript"), call["tool_call_id"], call.get("asked"))
                if why:
                    run, _ = _run(client, sid, register=False)
                    run.call("approval_abandon", approval_id=call["approval_id"], reason=why)
                else:
                    _run(client, sid, register=False, send="complete", tool_call_id=call["tool_call_id"],
                         decision_id=call["decision_id"], args_digest=call["args_digest"], status="error",
                         error=NO_POST_REPL if call.get("tool") == REPL else NO_POST)
            except SignerUnavailable:   # the next of these events tries again
                return
            except RPCError:   # its run ended, its approval was answered meanwhile, or its PostToolUse came
                pass
        try:
            os.remove(path)
        except FileNotFoundError:   # its PostToolUse removed it
            pass


def _prune():
    """Removes the runtime state no hook has written for a while: a session's after SESSION_KEEP_S, as it carries the
    session's constraints and transcript to its later runs (after an idle close, or a resume); any other (a tool
    call's, which one that never got its PostToolUse leaves behind, or a lock no state needs) after the signer's
    default run idle timeout, when the signer has closed its run. A session's ENDED marker is kept as its state is."""
    from tracekit.signer.service import IDLE_S
    now, ended, spooled = time.time(), _state("", ENDED).rsplit(".", 2)[1], SPOOL_TAG
    for f in sorted(glob.glob(os.path.join(glob.escape(autospawn.runtime_dir()), "claude-code-*")),
                    key=lambda f: f.endswith(".lock")):   # the state first, then the locks it no longer needs
        # lean: a lock goes only once its session state has; a hook that resumes that very session at this instant
        # could lock a fresh file beside one still held, so two runs get registered, rare enough for dev mode
        if f.endswith(".lock") and os.path.exists(f[:-len(".lock")] + ".json"):
            continue
        if ".tailer-" in f and os.path.exists(os.path.join(os.path.dirname(f), os.path.basename(f).split(".")[0]
                                                           + ".json")):   # a run's tailer's: kept with its session
            continue
        # a session's state (not claude-code-<sid>.<call>.json), its ENDED marker or what its hook kept of an outage
        session = f.endswith(".json") and (os.path.basename(f).count(".") == 1 or f.endswith(f".{ended}.json")) \
            or f".{spooled}." in os.path.basename(f)
        try:
            if os.path.getmtime(f) < now - (SESSION_KEEP_S if session else IDLE_S):
                os.remove(f)
        except OSError:   # removed by a parallel hook
            pass


@functools.lru_cache(maxsize=256)
def _tool_class(tool):
    # lean: the class in the dev signer's default policy; a signer with another policy may class the tool otherwise
    from tracekit.policy2 import classes, compile as policy_compile
    from tracekit.signer.service import DEFAULT_POLICY
    return classes.tool_class(policy_compile.tools(DEFAULT_POLICY), tool)


def _handle(client, p, event, sid, tid, end=None):
    if event == "PreToolUse":
        return _pre(client, p, sid, tid, end)
    if event in TOOL_EVENTS:
        return _post(client, p, sid, tid)
    if AGENT == "gptme" and event == "PromptObserved":
        prompt = p.get("prompt")
        if isinstance(prompt, str) and prompt:
            for value in _observe_values([prompt]):
                _run(client, sid, send="observe", source="gptme:prompt", trust="untrusted", value=value)
        return 0
    if AGENT == "droid" and event == "SubagentStop":
        def text(value):
            return value if isinstance(value, str) else json.dumps(
                value, ensure_ascii=False, sort_keys=True, default=str)

        parts = [f"task: {text(p['task_name'])}"] if p.get("task_name") is not None else []
        parts += [f"error: {text(p['task_error'])}"] if "task_error" in p and p["task_error"] is not None else []
        parts += [f"result: {text(p['task_result'])}"] if "task_result" in p and p["task_result"] is not None else []
        if not parts:
            return 0
        report = "\n".join(parts)
        transcript, errors = _transcript(p), []
        for value in _observe_values([report], MAX_HARNESS_TEXT):
            try:
                _run(client, sid, send="observe", transcript=transcript, source="droid:SubagentStop",
                     trust="untrusted", value=value)
            except Exception as e:
                errors.append(e)
        if len(report) > MAX_HARNESS_TEXT:
            try:
                _run(client, sid, send="observe", skip=1, transcript=transcript, source="droid:harness-cut",
                     trust="untrusted",
                     value=f"Harness text was cut after {MAX_HARNESS_TEXT} characters (SubagentStop).")
            except Exception as e:
                errors.append(e)
        if errors:
            raise errors[0]
        return 0
    if AGENT == "gptme" and event == "ToolObserved":
        from tracekit import agent_hooks, policy as policy_mod, privacy
        name = p["tool_name"]
        args = p["tool_input"]
        capture = policy_mod.load()[0].get("content_capture", "hashed")
        secret = any(privacy.mentions_dotenv(value) for value in agent_hooks._strings(args))
        value = privacy.content({"args": args, "result": p.get("tool_response")}, capture, secret)
        _run(client, sid, send="observe", source=f"gptme:tool-undecided:{name}"[:256], trust="untrusted", value=value)
        return 0
    if event == "SessionEnd":   # not at Stop: a background subagent's call may still be running then
        summing = AGENT != "claude-code" and _shows().say   # the app has no Stop hook here: its summary is the session's
        so_far = _so_far(sid) if summing else None   # (_unfinished removes the state it reads)
        _unfinished(client, sid)
        run, _ = _run(client, sid, register=False)
        try:
            if run:   # each hook is a process of its own: the session's stream and counter are in its state
                st = run.registered
                last = [{"stream": st["stream"], "client_seq": st["seq"] - 1}] if st.get("seq") else []
                run.call("close_run", reason=str(p.get("reason") or "session end")[:256],
                         **({"last_client_seq": last} if last else {}))
        except RPCError as e:
            if e.code not in GONE:   # closed already (idle), or a signer reset: only the state is left
                raise
        if run and summing:   # the session's summary, after the run is closed: it reads the whole run, and a hook has 1 s
            try:
                if said := _summary(client, run, sid, so_far):
                    OUT["say"] = [said]
            except Exception:   # advice only: the session ends without it
                pass
        transcript = (run.registered.get("transcript") if run else None) or _transcript(p)
        marker = _state(sid, ENDED)
        files.write_json(marker, _seen(transcript) or {})  # the next hook can see the marker as soon as state is gone
        unsent = {f for sp in _spools(sid) if sp.pending() for f in (sp.state_path, sp.lines_path)}   # for doctor to show
        for f in glob.glob(glob.escape(_state(sid)[:-len(".json")]) + "*"):
            if f != marker and f not in unsent:
                with contextlib.suppress(FileNotFoundError):   # a tailer that ended removes its own lock and log
                    os.remove(f)
        return 0
    transcript, prompt = _transcript(p), p.get("prompt") if event == "UserPromptSubmit" else None
    if event == "Stop":   # the harness says the model ended its turn: a signed end-of-turn marker (not SubagentStop)
        try:
            run, _ = _run(client, sid, send="observe", transcript=transcript, source=f"{AGENT}:Stop", trust="trusted",
                          value="")
        except Exception:   # a Stop it can't record is just missing: the event goes on as any other below
            pass
        else:
            if AGENT == "claude-code":
                try:
                    said = _summary(client, run, sid)
                except Exception:   # advice only: the turn ends without it
                    said = None
                if said:
                    print(json.dumps({"systemMessage": said}))
            return 0
    if event == "SessionStart":
        _prune()
    if isinstance(prompt, str) and prompt:   # the harness's submitted prompt, including harness wrappers
        source = p.get("source") if AGENT in ("claude-code", "opencode", "kilo") else None   # OpenCode's: normalise
        # a program's prompt through Claude Code's SDK is recorded as the request it is, under a source of its own:
        # only what a person typed is `<agent>:UserPromptSubmit` (TIPS' TOLD lessons read that alone)
        typed_by = f"{AGENT}:sdk:UserPromptSubmit" if source == "sdk" else f"{AGENT}:UserPromptSubmit"
        if source in (None, "user", "sdk"):
            typed, wrapped = prompt_parts(prompt)
        else:   # a turn no person typed (system, loop_wakeup, schedule_wakeup, poll_event): untrusted as a whole
            name = source if isinstance(source, str) and re.fullmatch(r"[a-z_]{1,64}", source) else "non-user"
            typed, wrapped = "", [(name, prompt, 0)]
        stated = [*dict.fromkeys(_live(typed) + (midline_live(prompt, wrapped) if AGENT == "claude-code" else []))]
        live = set(stated)
        unexpected = {}
        if AGENT == "claude-code":
            for source, value, start in wrapped:
                if not _midline(prompt, start):
                    for constraint in _states(prompt, source, value, start):
                        if constraint not in live:
                            unexpected.setdefault(constraint, source)
        lifted, not_lifted = [], []
        try:   # its constraints first: a prompt too large for one observe frame still adds them
            refused = _run(client, sid, transcript=transcript, stated=stated)[1]
        finally:
            errors = []
            try:
                # OpenCode 2.x proves no prompt typed: an empty one would read as the person's prompt
                # (findings_v2's hooked, hook_seqs), so only its untrusted record is kept
                if typed or AGENT not in ("opencode", "kilo"):
                    said = _run(client, sid, send="observe", transcript=transcript, source=typed_by, trust="trusted",
                                value=typed)[1]
                    cites = said.get("run_seq") if isinstance(said, dict) else None
                    if typed and cites is not None:
                        lifted, not_lifted = _lift(client, sid, typed, stated, cites)
            except Exception as e:
                errors.append(e)
            grouped = {}
            for source, value, _ in wrapped:
                grouped.setdefault(source, []).append(value)
            cut, sources = [], list(grouped.items())
            for index, (source, values) in enumerate(sources):
                text_size = sum(map(len, values))
                share, extra = divmod(MAX_HARNESS_TEXT, len(sources))
                recorded = min(text_size, share + (index < extra))
                for value in _observe_values(values, recorded):
                    try:
                        _run(client, sid, send="observe", transcript=transcript, source=f"{AGENT}:{source}",
                             trust="untrusted", value=value)
                    except Exception as e:
                        errors.append(e)
                if recorded < text_size:
                    cut.append(source)
            if errors:
                raise errors[0]
        messages = [_told(stated)] if stated else []
        if lifted:
            messages.append("[tracekit] lifted, from your message: " + ", ".join(_named(*c) for c in lifted))
        messages += [f"[tracekit] not lifted: {_named(*c)}: {why}" for c, why in not_lifted]
        if unexpected and AGENT == "claude-code":
            sources = ", ".join(sorted(set(unexpected.values())))
            names = sorted(_named(*c) for c in unexpected)
            shown, more = names[:3], len(names) - 3
            detail = ", ".join(shown) + (f" and {more} more" if more > 0 else "")
            messages.append(f"[tracekit] {len(unexpected)} constraint(s) in text you pasted or the harness added "
                            f"({sources}: {detail}) were recorded, not made live")
        if cut:   # the cut text is an observation the signer never gets: one client_seq skipped says so (_send)
            _run(client, sid, send="observe", skip=1, transcript=transcript, source=f"{AGENT}:harness-cut",
                 trust="untrusted",
                 value=f"Harness text was cut after {MAX_HARNESS_TEXT} characters ({', '.join(cut)}).")
            messages.append(f"[tracekit] oversized untrusted text was cut after {MAX_HARNESS_TEXT} characters "
                            f"({', '.join(cut)}); for the rest of the run a from: untrusted rule applies to every "
                            f"call its pattern matches, whatever the value's source")
        answer = {"systemMessage": "\n".join([FULL] * bool(refused) + messages)} if messages and \
            AGENT == "claude-code" else {}   # Claude Code then shows this, not stderr: FULL goes here too
        given = None if refused else _context(client, p, sid, transcript, event, typed)   # read only at exit 0
        if given and AGENT == "claude-code":
            answer["hookSpecificOutput"] = {"hookEventName": event, "additionalContext": given}
        elif given:   # another app's own JSON: harness_hooks writes it (agent_hooks.context_reply)
            OUT["context"] = (event, given)
        if answer:
            print(json.dumps(answer))
        return 1 if refused else 0   # shown to the person (FULL, on stderr), never blocking the prompt
    # SessionStart, or any other first event of the session, registers the run; a resumed (or forked) session's
    # transcript holds its earlier history, which earlier runs recorded
    _run(client, sid, transcript=transcript, start=(p.get("source") or "") if event == "SessionStart" else None)
    given = _context(client, p, sid, transcript, event) if event == "SessionStart" else None
    if given and AGENT == "claude-code":
        print(json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": given}}))
    elif given:
        OUT["context"] = (event, given)
    return 0


def _lessons(client, p, sid, transcript, event, prompt=None):
    """The lessons block (lessons.for_agent: the approved lessons of the session's project) at the session's first
    prompt, ranked against its typed part, and again at a SessionStart after a compaction or a resume, which may have
    summarised it away. Before it, a signed observe (source lessons.SOURCE) names the ids of the lessons given and the
    block's sha256, never their text: a lesson's values never enter the run's provenance index, and the folder's git
    history with the hash proves the text. None, and nothing given, when TRACEKIT_LESSONS=0, the session had it, there
    is none, or anything fails: a prompt is never blocked for it. Reads only the lessons folder."""
    if AGENT != "claude-code":
        return None
    from tracekit import lessons   # here: a PreToolUse never pays for importing it
    if os.environ.get(lessons.OFF) == "0":
        return None
    try:
        path = _state(sid)
        if event == "UserPromptSubmit" and (_load(path) or {}).get("lessons"):
            return None
        got = lessons.for_agent(p.get("cwd"), prompt, check=lambda notes: lessons.verified(client, notes))
        if not got["block"]:
            return None
        _run(client, sid, send="observe", transcript=transcript, source=lessons.SOURCE, trust="trusted",
             value=got["given"])
        _flag(path, "lessons")
        return got["block"]
    except Exception:   # advice only: the prompt goes on without it
        return None


def _flag(path, key, value=True):
    with open(path[:-len(".json")] + ".lock", "a") as lk:   # as _run: parallel hooks must not lose its other keys
        lock_file(lk)
        st = _load(path)
        if st:
            files.write_json(path, dict(st, **{key: value}))


def _notice(client, sid, event, resumed=False, source=None):
    """The notice text (NOTICE_SYSTEM in system mode, NOTICE in any other) at the session's first prompt and again at a
    SessionStart after a compaction or a resume (`resumed`), after a signed observe (source NOTICE_SOURCE) that names
    its sha256, so the record proves the agent was told. An app whose hooks have no prompt event in NOTICE_EVENTS gets
    it at each SessionStart, but a resumed gptme conversation (`source` resume): gptme gives a hook's session-start
    messages to a new conversation only. None, and nothing given, when TRACEKIT_AGENT_NOTICE=0, the app's own docs give
    its hook no way to add context at this event, the session had it, or anything fails (the signer unreachable for the
    record too): a prompt is never blocked for it. The observe goes on a stream of its own, one event long, so one the
    signer doesn't take leaves no client_seq gap in the session's (a gap marks its provenance partial). An app in
    NOTICE_EACH_PROMPT gets the text again at each later prompt, with no second observe, while its sha256 is the signed
    one (the session's state keeps it)."""
    events = NOTICE_EVENTS.get(AGENT, ())
    if event not in events or os.environ.get(NOTICE_OFF) == "0" or (
            event == "SessionStart" and not resumed and "UserPromptSubmit" in events) or (
            AGENT == "gptme" and source == "resume"):
        return None
    try:
        path = _state(sid)
        st = _load(path)
        if not st or st.get("ended"):
            return None
        text = NOTICE_SYSTEM if client and system_signer(client.signer) else NOTICE
        value = {"sha256": hashlib.sha256(text.encode()).hexdigest()}
        if event == "UserPromptSubmit" and st.get("notice"):
            return text if AGENT in NOTICE_EACH_PROMPT and st["notice"] == value["sha256"] else None
        try:
            RunHandle(client, st).call("observe", stream=uuid.uuid4().hex, client_seq=0, source=NOTICE_SOURCE,
                                       trust="trusted", value=value)
        except RPCError as e:   # the stored run was closed (idle): _run registers a new one and sends it there
            if e.code not in GONE:
                raise
            _run(client, sid, send="observe", source=NOTICE_SOURCE, trust="trusted", value=value)
        _flag(path, "notice", value["sha256"])
        return text
    except Exception:   # advice only: the prompt goes on without it
        return None


def _context(client, p, sid, transcript, event, prompt=None):
    """What the hook adds to the agent's context at those points: the notice, then the lessons, in one block."""
    resumed = event == "UserPromptSubmit" or p.get("source") in ("compact", "resume")
    return "\n\n".join(x for x in (_notice(client, sid, event, resumed, p.get("source")),
                                   resumed and _lessons(client, p, sid, transcript, event, prompt)) if x) or None


def _entry(event=None):
    """`event`: the hook event from the command line, or None."""
    # UTF-8 JSON, read as bytes where stdin has them (as agent_hooks.stdin_text): Windows decodes a pipe with its ANSI
    # code page
    raw = sys.stdin.buffer.read().decode("utf-8", "replace") if hasattr(sys.stdin, "buffer") else sys.stdin.read()
    try:
        p = json.loads(raw) if raw.strip() else {}
    except (ValueError, RecursionError):   # nested too deep to read
        p = None
    if not isinstance(p, dict) and event:
        pre = event == "PreToolUse"
        print(f"[tracekit] the {event} hook payload is not a JSON object; "
              + ("tool call blocked" if pre else "event not recorded"), file=sys.stderr)
        return 2 if pre else 0
    return handle(dict(p, hook_event_name=event) if event else p if isinstance(p, dict) else {})


def handle(p, begun=None):
    """One hook event in Claude Code's payload shape (tracekit.integrations.harness_hooks maps the other harnesses'
    onto it), in a hook that began at `begun` (time.monotonic(); default now): its deadline() bounds every wait.
    -> exit code: 0 lets the call proceed, 2 blocks it; the reason is on stderr. Only a PreToolUse is ever
    blocked: any other event that fails returns 1, a non-blocking error the harness shows (2 would erase a prompt, or
    send the agent back to work at Stop), and its tool calls are still decided at PreToolUse. An event let through (0)
    may also tell the person, once per session, that the signer runs another Tracekit version (_skew): in Claude Code's
    systemMessage, joined to the one JSON object it reads from stdout; for the other harnesses on stderr."""
    out, notice = io.StringIO(), None
    TOLD.clear()
    OUT.clear()
    with contextlib.redirect_stdout(out), warnings.catch_warnings():
        warnings.filterwarnings("ignore", SKEW)
        code, client = _event(p, deadline(p.get("hook_event_name"), begun or time.monotonic()))
        if code == 0 and client:
            try:
                notice = _skew(client, p.get("session_id"))
            except Exception:   # advice only: the call's answer stands without it
                pass
    text = out.getvalue()
    told = TOLD[0] if TOLD else None
    if (notice or told) and AGENT == "claude-code":
        try:
            answer = json.loads(text) if text.strip() else {}
        except ValueError:   # not the one object Claude Code reads: the notice goes to stderr
            answer = None
        if isinstance(answer, dict):
            said = "\n".join(m for m in (notice, told, answer.get("systemMessage")) if isinstance(m, str))
            text, notice = json.dumps({**answer, "systemMessage": said}) + "\n", None
    elif (notice or told) and _shows().say:   # another app's message field: harness_hooks writes it in that app's JSON
        OUT["say"] = [m for m in (notice, told) if m] + OUT.get("say", [])
        notice = None
    sys.stdout.write(text)
    if notice:
        print(notice, file=sys.stderr)
    return code


def _event(p, end=None):
    """handle's answer to one event, by the hook's deadline `end`: (exit code, the client that asked the signer, or
    None)."""
    name, sid, tid = p.get("hook_event_name"), p.get("session_id"), p.get("tool_use_id")
    pre = name == "PreToolUse"
    missing = [k for k, v in (("session_id", sid), ("tool_use_id", tid if name in TOOL_EVENTS else "-"))
               if not isinstance(v, str) or not v]
    if missing:   # never defaulted: the signer records the gap from what it did not receive
        print(f"[tracekit] hook payload has no {', '.join(missing)}; "
              + ("tool call blocked" if pre else "event not recorded"), file=sys.stderr)
        return 2 if pre else 0, None
    failed, code = ("blocking", 2) if pre else ("event not recorded", 1)
    try:
        client = HookClient(answer_by=end)
    except Exception as e:   # a TRACEKIT_SIGNER that is not the system signer, or an unreadable system config
        print(f"[tracekit] {e}; {failed}", file=sys.stderr)
        return code, None
    seq = _next_seq(sid)   # (how many client_seq values this event's failed send takes: _spool_keep)
    try:
        return _handle(client, p, name, sid, tid, end), client
    except SignerUnavailable as e:   # the signer unreachable: the run's fail mode for the tool's class (a local
        # OSError, a full disk, is no outage: it blocks below, as the call could not be counted)
        fix, sc, why, asked = "", {}, None, False
        try:
            sc = system_config() or {}
            if sc and not sc.get("signer") and not os.environ.get("TRACEKIT_SIGNER"):   # v1 system mode: no v2 signer
                from tracekit.doctor import REINIT   # system mode's init (docs/deploy.md); a rare path, loaded here
                fix = (". This host is in v1 system mode (the system config names no v2 signer): set up v2 system "
                       f"mode, {REINIT} (--no-hooks with the Claude Code plugin)")
            closed = bool(sc.get("signer")) or not fail_open(   # system mode: always closed
                (_load(_state(sid)) or {}).get("fail_modes"), _tool_class(p.get("tool_name") or "?"))
        except Exception:
            closed = True
        if pre and not closed:   # an open fail mode: secrets, deploys, payments and pushes to main still fail closed
            from tracekit.policy2 import failclosed   # (only with no signer answering: loaded here)
            try:
                closed, why, asked = failclosed.decide(p.get("tool_name") or "?", p.get("tool_input"), sc.get("policy"),
                                                       p.get("typed_text"))   # (harness_hooks: text typed into a terminal)
            except Exception as x:   # (never a reason to let the call run)
                closed, why, asked = True, f"the hook could not read the call ({type(x).__name__})", False
        asked = asked and closed and _may_ask(client, p)   # a call the policy would hold: the app's own prompt, where it asks
        how = "asked" if asked else "blocked" if closed else "allowed"
        reason = why or ("the signer isn't answering and this run fails closed" if closed else None)
        kept, started = _spool_outage(sid, p, name, seq, how if pre else None, reason)
        what = _what(p.get("tool_name") or "?", p.get("tool_input")) if pre else None
        if pre:
            code = 0 if asked or not closed else 2
            local = "; kept by the hook while the signer was down" if kept else ""
            failed = ("asking in the app's own prompt" + local if asked else f"blocking (fail-closed{': ' + why if why else ''})"
                      + local if closed else f"allowing (fail-open){local}")
        elif kept:
            failed, code = "kept by the hook while the signer was down", 0
        print(f"[tracekit] signer unreachable ({e}); {failed}{fix}", file=sys.stderr)
        told = [_outage_line()] if started else []
        if asked:
            print(json.dumps({"hookSpecificOutput": {
                "hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason":
                f"Tracekit's signer isn't answering, so nothing can hold this for an approval. Your agent wants to run "
                f"{what}: {_blocked_because(reason)}. Allow?\nAllowing records it as allowed by you in Claude Code: the hook "
                "keeps it, and the signer signs it, as the app's word, when it answers again."}}))
        elif pre and kept and closed:
            told.append(f"[tracekit] blocked {what}: {_blocked_because(reason)}. The hook kept it; run it again once the "
                        "signer is back.")
        elif pre and not kept:
            told.append("[tracekit] the signer isn't answering, so this call is not being recorded: "
                        f"{what} was {'blocked' if code == 2 else 'allowed'} ({'fail-closed' if code == 2 else 'fail-open'}); "
                        "the gap is recorded once it answers again.")
        if AGENT == "claude-code" and told:
            _tell("\n".join(told))   # (the first told line is the one handle prints)
        elif told:
            print("\n".join(told), file=sys.stderr)
        return code, client
    except Exception as e:   # a signer refusal or a crash: never a reason to let the call run
        print(f"[tracekit] hook error ({type(e).__name__}: {e}); {failed}{_no_room(e)}", file=sys.stderr)
        return code, client
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(_entry(*sys.argv[1:2]))
