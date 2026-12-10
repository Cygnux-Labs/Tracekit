# `tracekit audit`

`tracekit audit` is a read-only command that replays the tool calls found in local coding-agent transcripts through the policy engine and reports what the current policy would have held or denied. Each call is decided as the signer decides it: an MCP tool (`mcp__<server>__<tool>`) also as `mcp:<server>/<tool>` and under its bare name, and a PowerShell command also as a shell line.

It does not start a signer, does not write anything, and does not make network calls. It is a replay against today's policy, not a signed record. Tracekit never recorded these calls, so nothing here is evidence.

It is experimental ([support](support.md)): it works and is tested, but may change.

## Usage

```
tracekit audit [ROOT | --calls FILE] [--agent NAME] [--policy PATH] [--since 7d] [--show] [--all] [--json | --share]
```

```
$ tracekit audit --since 7d --show
a replay against today's policy, not a signed record
policy: …/tracekit/policy2/packs/dev.yaml (sha256:…)

read: claude (~/.claude/projects): 1204 calls in 31 sessions
1204 tool calls in 31 sessions since 7d: Tracekit would have denied 2 and held 9 for a person; it would have flagged 57 and allowed 1136.
…
by rule:
  TK-F003: 41  (destructive)
  TK-A002: 3  (deleting a remote Git ref)
  TK-D004: 1  (recursive delete of root or home)
…
denied and held calls (--all for every call):
  4f1c…  2026-10-28T14:02:11+00:00  Bash  deny  rules=TK-D004,TK-F003  text='Bash rm -rf ~/'
```

(The numbers above are an example, not a measurement.)

- `ROOT` is a Claude Code transcripts' folder (Codex's with `--agent codex`, Open Interpreter's with
  `--agent interpreter`, Cursor's with `--agent cursor`,
  Cline's with `--agent cline`, Gemini CLI's with `--agent gemini`, Qwen Code's with `--agent qwen`, Copilot CLI's with `--agent copilot`, OpenCode's data folder with `--agent opencode`, Kilo Code's data folder with `--agent kilo`, and another agent's once it has a reader); a folder that doesn't exist is
  an error (exit 2). With no ROOT and no `--calls`, audit reads every known agent's default folder that exists
  (see [What it reads](#what-it-reads)), and exits 2 when there is none.
- `--calls FILE` reads the calls from a [calls file](#calls-file) instead (`-` for stdin). FILE must be a regular
  file: a pipe (as `<(...)` gives) goes to `--calls -`. A file it can't open, or `--calls -` with no standard input,
  exits 2 with the reason; for a FILE that isn't a regular file, what it is: a directory, a pipe, a symlink (audit
  follows none), or another file that isn't regular, such as `/dev/null`.
- `--agent NAME` takes an agent's name as `tracekit init --agent` does (`claude`, `codex`, `interpreter`, `cursor`, `gemini`,
  `qwen`, `copilot`, `opencode`, `kilo`, ...). With `--calls`, each call is decided as that agent's Tracekit hook would decide it: a call the hook
  denies before it maps it (OpenCode's and Kilo's `batch`, Kilo's `notebook_execute`, goose's Code Mode, Crush's `agent`, `agentic_fetch`, `agent_dispatch` and `agent_send`, a Devin
  call missing the argument it is decided on) is a deny by `TK-HOOK-BLOCKED`; the others are mapped as the hook maps
  them, so `run_shell_command` or `Shell` is decided as `Bash`. A line the mapping can't take (nested too deep) counts
  as malformed. Without `--agent`, names are taken as Tracekit's (`Bash`, `Write`, `Edit`, `Read`, `WebFetch`,
  `mcp__<server>__<tool>`). With ROOT, it names the reader that reads ROOT, and its calls are mapped as with
  `--calls`. An agent with no reader (every agent but `claude`, `codex`, `interpreter`, `cursor`, `cline`, `gemini`, `qwen`, `copilot`, `opencode` and `kilo`)
  needs `--calls FILE`, and `--agent claude`, `codex`, `interpreter`, `cursor`, `cline`, `gemini`, `qwen`, `copilot`, `opencode` or `kilo` a ROOT or `--calls FILE`:
  without them it exits 2.
- `--policy` selects a policy file (default: the dev pack, `tracekit/policy2/packs/dev.yaml`).
- `--since` limits the replay (e.g. `7d`, `24h`, `30m`, or an ISO-8601 time, UTC unless it gives an offset); a call
  without a timestamp is kept. A `--since` that isn't in the past, or that no date can name, exits 2.
- `--show` includes each call as an approver sees it: its secrets redacted as the signer redacts them (`.env` content
  too), cut to 72 characters.
- `--all` lists every call; without it, only the calls Tracekit would have denied or held for a person.
- `--json` emits a machine-readable report, with every call.
- `--share` prints the counts alone, to post as a [field report](field-reports.md): the window's length, the number
  of sessions, the calls by decision, and each rule by the decision of the calls it matched, marked `also matched,
  not why` when the rule's section isn't that decision and `not placed` for an engine check. A rule id that isn't
  Tracekit's own is counted as `custom rule`. No session, path, time, call or rule description. A TK-SHELL-PARSE
  hold also gives its cause's count on its own line (e.g. `ask TK-SHELL-PARSE quote 2`): the lines hold only how
  many calls the policy couldn't read for each cause in the engine's fixed list of cause names (`quote`, `input`,
  `name`, …), never the command itself. With `--since`, it also prints the calls by decision numbered from the
  window's start — for each day up to 28 days (`Day 1`, 24 hours each), or each week over 28 days (`Week 1`, 7 days
  each; the last week may be shorter), a day or week with no calls too — and the calls with no time (a calls-file line
  without `time`) on a `No time` line. A day or week line holds no date, weekday or hour, and the window's start isn't
  printed, but with the date you post it, a reader can tell which days or weeks the agent ran. Without `--since` there
  are no day or week lines: day 1 would be the first call's, and say how far back the transcripts go.

The report always begins with the disclaimer: "a replay against today's policy, not a signed record".

## What it reads

One reader per agent, each with its default folder:

| Agent | Default folder |
|---|---|
| `claude` | `$CLAUDE_CONFIG_DIR/projects` when it is set, else `~/.claude/projects` |
| `codex` | `$CODEX_HOME/sessions` and `$CODEX_HOME/archived_sessions` when it is set, else `~/.codex/sessions` and `~/.codex/archived_sessions`; its Code Mode's nested tool calls are read too |
| `interpreter` | `$INTERPRETER_HOME/sessions` when it is set, else `~/.openinterpreter/sessions`; [`INTERPRETER_HOME`](https://github.com/openinterpreter/open-interpreter/blob/cc09c2e27612fd23e3247d7e390d53a3a4bcb4d9/codex-rs/utils/home-dir/src/lib.rs#L5-L35) and the [`sessions/YYYY/MM/DD/rollout-*.jsonl` layout](https://github.com/openinterpreter/open-interpreter/blob/cc09c2e27612fd23e3247d7e390d53a3a4bcb4d9/codex-rs/rollout/src/recorder.rs#L1700-L1721) come from Open Interpreter's source at `cc09c2e2` (`rust-v0.0.71`), not a run |
| `cursor` | `~/.cursor/projects` |
| `cline` | `$CLINE_SESSION_DATA_DIR`, else `$CLINE_DATA_DIR/sessions`, else `~/.cline/data/sessions` (`$CLINE_DIR` moves `~/.cline`); and, for tasks from before Cline 4.0, `saoudrizwan.claude-dev/tasks` in VS Code's global storage: `~/Library/Application Support/Code/User/globalStorage` (macOS), `~/.config/Code/User/globalStorage` (Linux), `%APPDATA%\Code\User\globalStorage` (Windows) |
| `gemini` | `$GEMINI_CLI_HOME/.gemini/tmp` and `$GEMINI_CLI_HOME/.cache/.gemini/tmp` when `GEMINI_CLI_HOME` is set, else `~/.gemini/tmp` and `~/.cache/.gemini/tmp` (the second is Gemini CLI's macOS Seatbelt sandbox runtime folder) |
| `qwen` | `$QWEN_RUNTIME_DIR/projects` when it is set, else `$QWEN_HOME/projects`, else `~/.qwen/projects` |
| `copilot` | `$COPILOT_HOME/session-state` when it is set, else `~/.copilot/session-state` |
| `opencode` | `$XDG_DATA_HOME/opencode` when it is set, else `~/.local/share/opencode` (`opencode.db`) |
| `kilo` | `$XDG_DATA_HOME/kilo` when it is set, else `~/.local/share/kilo` (`kilo.db`) |

The line after the policy, `read:`, names each agent read, its folder (the calls file's path, or `-`, with
`--calls`), and its calls and sessions; `--json` has the same under `agents`, and gives each call its `agent`. An
agent read from more than one of its default folders is one entry: its calls and sessions add up, and `folder` is the
list of them.

Claude Code's reader reads every `.jsonl` file under its folder, at any depth: each Claude Code session's transcript, and its subagents' files
(`<session>/subagents/*.jsonl`, a workflow's agents' in `<session>/subagents/workflows/<workflow>/`), which count
under that session. Each line is a JSON object; assistant messages may contain `tool_use` blocks. A tool use whose id
was read already (a resumed or forked session's file repeats the calls it copied) counts once. The reader reuses
`tracekit.hook.transcript_entries` and the policy engine from `tracekit.policy2.engine`.

Codex's reader reads `rollout-*.jsonl` files under `$CODEX_HOME/sessions/YYYY/MM/DD/` and `$CODEX_HOME/archived_sessions/` when `CODEX_HOME` is set, else `~/.codex/sessions/YYYY/MM/DD/` and `~/.codex/archived_sessions/`. To replay Codex only, use `tracekit audit "$CODEX_HOME/sessions" --agent codex --since 7d` (or `archived_sessions`), or `tracekit audit ~/.codex/sessions --agent codex --since 7d` when `CODEX_HOME` is unset. Each `response_item` call
is rebuilt as the PreToolUse payload Codex sends for it (`exec_command` arrives as `Bash` with its `cmd` as `command`,
and MCP tools arrive as `mcp__<server>__<tool>`), then decided as Tracekit's Codex hook decides that payload
(`apply_patch` as an `Edit` of the files its patch names). Calls without a matching PreToolUse hook, such as
`write_stdin`, are skipped. Repeated calls with the same id and mapped contents count once; calls with no valid id
are counted without deduplication. When both `sessions` and `archived_sessions` are read with no ROOT, each folder is read separately, so a rollout copied into both folders (Codex moves a rollout when archiving) counts in each.

Codex's Code Mode gives the model one `exec` tool whose script calls the real tools, and a rollout records those nested calls only as `event_msg` lines of type `item_completed`, not as `response_item` calls. The reader decides each of them as the hook did: a `CommandExecution` as `Bash` (the `-lc` script of its argv), a `FileChange` as an `Edit` of its files, a `McpToolCall` as `mcp__<server>__<tool>` and an `ImageView` as a `Read` of its path; a call that failed or was declined is decided too, as the hook decided it before it ran, and a command the user typed themselves, or input to a running one, is skipped. An item whose id a `response_item` call holds, or that the file repeats, counts once. An item the reader can't read (an `Extension` item, a kind it doesn't know, a shape it doesn't expect) is counted as not readable, never dropped: the report and `--share` say "Codex Code Mode nested calls: N read, M not readable (not decided)" (`nested_calls` in `--json`) whenever the rollouts hold any.

Open Interpreter uses the same reader, including native and Code Mode nested calls; aliases such as `bash` and
`read_file` are mapped as its live hook maps them.

Cursor's reader reads the agent transcripts Cursor writes for each chat, of its IDE's agent and of the `cursor-agent`
CLI: `<project>/agent-transcripts/<id>/<id>.jsonl` under its folder (an older build's flat `<id>.jsonl`, and a
subagent's file in `<id>/subagents/`, which counts under `<id>`). A ROOT can also be one project's folder or its
`agent-transcripts` folder. Each line is a JSON object; a `role: assistant` line's message may contain `tool_use`
blocks, whose names are mapped as Cursor's Tracekit hook maps them (`Shell` is decided as `Bash`). A line has no time,
no id and no tool result: with `--since`, a file last written before the window is skipped and one written in it
counts whole, and a call can't be told from a copy of it, so each line counts. The IDE's chat database (`state.vscdb`)
isn't read.

Cline's reader reads each task in its folder: `<id>/<id>.messages.json`, where Cline 4.0 and later (the CLI and the
VS Code extension) keep a session, and `<id>/api_conversation_history.json`, where earlier releases of the extension
kept a task, in VS Code's global storage (`saoudrizwan.claude-dev/tasks` under `~/Library/Application
Support/Code/User/globalStorage` on macOS, `~/.config/Code/User/globalStorage` on Linux and
`%APPDATA%\Code\User\globalStorage` on Windows; Cline 4 reads those but doesn't move them, so with no ROOT audit
reads each of those that exists as well). Like Claude Code's reader, it stays inside its folder, through a Windows
directory junction too. Each `tool_use` block of an assistant message is a call, mapped as Tracekit's Cline hook maps
it, so every command of a `run_commands` and every file of a `read_files` is decided; a call the hook can't read is a
deny by `TK-HOOK-BLOCKED`. A message's `ts` is its time, else the file's modification time. The task's id is its
session. A file that isn't JSON of that shape counts as one malformed entry. A call an older task wrote as XML in the
message's text, rather than as a `tool_use` block, isn't read.

Gemini CLI's reader reads each project's `chats` folder under its tmp folder (give that, `~/.gemini`, one project's
folder or its `chats` folder as ROOT; any other folder is refused, naming the one to give): `<project>/chats/session-*.jsonl` (JSON
lines, since Gemini CLI 0.39), `<project>/chats/session-*.json` (one JSON object a session, before 0.39), and a
subagent's `<project>/chats/<parent session id>/<id>.jsonl` (`<id>.json` before 0.39), which counts under its parent's
session. The project's other files are not read, whatever the project is named. Tool calls are in a message's
`toolCalls`, and in a `$set` line's full history; Gemini CLI writes a message again each time it updates, so a call
counts once, by its id, as its last copy has it. A call stays counted after a `$rewindTo`: the conversation dropped it,
but the agent made it. Each call is decided as Gemini CLI's Tracekit hook decides it, so `run_shell_command` is decided
as `Bash`. A record whose messages or tool calls aren't the lists and objects Gemini CLI writes counts as one malformed
entry.

Qwen Code's reader reads each project's `chats` folder under its projects folder, as Qwen Code 0.27.4 writes them
(give that, the folder that holds it, such as `~/.qwen`, one project's folder or its `chats` folder as ROOT; any other
folder is refused, naming the one to give): `<project>/chats/<session id>.jsonl`, one JSON record a line. The project's
other files are not read. Its folder is in Qwen Code's runtime folder: `$QWEN_RUNTIME_DIR` when it is set, else
`$QWEN_HOME`, which is Qwen Code's own folder (it replaces `~/.qwen`, not `~`), else `~/.qwen`. A call is a
`functionCall` part of an `assistant` record's message, at that record's time; it counts once in its session, by its
id (`qwen --continue` appends to the same file and writes no earlier call again). Qwen Code also logs each call it
runs in a `ui_telemetry` record (`qwen-code.tool_call`), the session's own and a background agent's, such as its memory
extractor's, which has no other record; Qwen Code 0.27.4 sends those to the PreToolUse hook too, so a call only
telemetry holds counts as well, and one both hold counts once. Each call is decided as Qwen Code's Tracekit hook
decides it, so `run_shell_command` is decided as `Bash`. A line that isn't JSON, or a record of the wrong shape, counts
as one malformed entry; a session file with no Qwen Code record in it (an empty file, or one that isn't Qwen Code's)
is reported unreadable, never read as a session with no calls.

GitHub Copilot CLI's reader reads each session's `events.jsonl` under its `session-state` folder (give that, the
folder that holds it, such as `~/.copilot`, or one session's folder as ROOT; any other folder is refused, naming the
one to give): `<session id>/events.jsonl`, one event a line. The session's other files are not read. Its folder is in
`$COPILOT_HOME` when it is set (Copilot CLI's own folder: it replaces `~/.copilot`), else in `~/.copilot`. A call is a
`tool.execution_start` event, which Copilot CLI writes for each call the model asks for before its permission check,
so a call the person turned down counts too; a sub-agent's calls are in its parent session's file (with `agentId`)
and count there. A call's time is the event's `occurredAt` (on a copy recorded later), else its `timestamp`; it
counts once in its session, by its id, so a resumed session or an event written twice doesn't count it again. Each
call is decided as Copilot CLI's Tracekit hook decides it, so `bash` is decided as `Bash` and `view` as `Read`. A
line that isn't JSON, or a `tool.execution_start` whose data, tool name or arguments aren't what Copilot CLI writes,
counts as one malformed entry. An `events.jsonl` with neither a `session.start` nor a `tool.execution_start` event
in it (an empty file, or a format the reader doesn't know) is reported unreadable, never read as a session with no
calls; a session with a `session.start` and no tool call reads as 0 calls.

OpenCode's reader reads the `part` table of its SQLite database, `opencode.db`, as OpenCode 1.x writes it (give
OpenCode's data folder, `~/.local/share/opencode`, as ROOT; any other folder is refused, naming what to give). The
database is opened read only, so OpenCode may be running. A call is a `part` whose JSON has `"type":"tool"` and whose
state isn't `pending`, at the time it started (its own `time.start`, else the part's), counted under its session's
root session (a subagent's session has a `parent_id`). A call counts once by its call id, tool, arguments and start
time, not by its session: a forked session copies every part of its parent, and counts under the first session that
holds it. A part without a call id is always counted. Each call is decided as OpenCode's Tracekit hook decides it, so
`bash` is decided as `Bash`. A part with `"type":"tool"` that isn't a tool call's shape counts as one malformed entry;
other parts are not read. A file that isn't an OpenCode database is refused, and so is OpenCode 2.x's (it keeps its
sessions in `session_v2` (and from 2.3 `session_part`), even in a database upgraded from 1.x): use `--calls`.
With no ROOT, an OpenCode folder that holds no database yet (OpenCode creates the folder before its first session) is
listed as unreadable and the other agents' folders are still read.

Kilo Code's reader reads the `part` table of its SQLite database, `kilo.db` (`kilo-<channel>.db` for non-release channels),
in `$XDG_DATA_HOME/kilo` when set else `~/.local/share/kilo` (matching `@kilocode/cli` 7.8.40 / 7.8.43, which uses the same
`session` and `part` tables as OpenCode 1.x). Subagent sessions (`parent_id`), forked sessions (`callID` deduplication),
read-only opening, and missing-database handling follow the same rules as OpenCode's reader, and each call is decided as
Kilo Code's Tracekit hook decides it (`batch` and `notebook_execute` are denied by `TK-HOOK-BLOCKED`).

When Gemini CLI runs in its macOS Seatbelt sandbox (turned on with `-s` or `GEMINI_SANDBOX`, which sets
`SANDBOX=sandbox-exec` inside it), its runtime state, sessions included, is in `$GEMINI_CLI_HOME/.cache/.gemini/tmp`
when `GEMINI_CLI_HOME` is set, else `~/.cache/.gemini/tmp`. Audit reads that folder by default alongside
`.gemini/tmp` (or pass it as ROOT with `--agent gemini` to replay only sandboxed sessions). Gemini CLI deletes sessions
older than 30 days by default (`general.sessionRetention`), so older calls can't be audited: set a longer
`general.sessionRetention.maxAge` in its settings to keep them.

The readers follow no symlink. Files and folders they can't read are counted and skipped, and so is a line that isn't
JSON.

## Calls file

Any agent, or any log, can be audited by turning it into a calls file: one JSON object a line.

```json
{"time": "2026-11-10T14:02:11Z", "session": "s1", "tool": "Bash", "args": {"command": "rm -rf build"}}
```

`tool` (a string) and `args` (an object) are required; a line without them counts as malformed. `time` (ISO-8601, UTC
unless it gives an offset) and `session` are optional: a call without a time is kept whatever `--since`, a `time`
that isn't ISO-8601 (an epoch number, say) counts the line as malformed, and a call without a session counts under
the file's name (`stdin` for `-`). With `--share`, a calls file read without `--since` is "the whole calls file".

For example, a log of one JSON object a line with `ts`, `tool` and `input`:

```
jq -c '{time: .ts, tool: .tool, args: .input}' agent.log | tracekit audit --calls - --since 7d
```

## Output

- After the disclaimer and the policy, the `read:` line: each agent read, with its folder, calls and sessions.
- Then how many calls in how many sessions, and how many Tracekit would have denied, held, flagged and allowed.
- Counts per verdict (`deny`, `ask` / held, `flag`, `allow`). A call the policy engine fails on counts as a deny
  (`TK-ENGINE-ERROR`), as the signer would decide it. A shell command that is neither text nor an argv of strings
  (an argv with an item that isn't a string, say), with any `--agent` or none, is held (`TK-SHELL-PARSE`), as the
  signer holds it; with `--agent cline` or `--agent devin`, a call that agent's hook can't read is denied
  (`TK-HOOK-BLOCKED`), as its hook blocks it before the signer sees it. So is a goose `read_image` call whose source
  Tracekit can't read as a URL (`http://[::1/cat.png`): that is the v2 hook's answer, while the v1 hook allows such a
  call under the default fail-open mode.
- Counts per rule id, most first, each with what the rule is (its `reason` or `label`, or the viewer's words for the
  engine's own rules).
- The session and timestamp of each denied or held call (every call with `--all`), and its redacted text with
  `--show`.

## Limitations

It sees only the tool calls the transcript holds, decided by today's policy. A transcript the agent could edit is not evidence. See [limits](limits.md#audit-tracekit-audit).
