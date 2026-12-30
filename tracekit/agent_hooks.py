"""Hooks for Codex CLI, Cursor, Gemini CLI, OpenCode, Kilo Code, goose, Qwen Code, Factory Droid, Antigravity CLI, Crush,
Devin (CLI and Desktop), Cline (CLI and VS Code extension), GitHub Copilot CLI, CodeBuddy Code, jcode, Kiro CLI, Open
Interpreter and Pi, on the Claude Code pipeline.

    tracekit init --dev --agent codex        # ~/.codex/hooks.json
    tracekit init --dev --agent cursor       # ~/.cursor/hooks.json
    tracekit init --dev --agent gemini       # ~/.gemini/settings.json
    tracekit init --dev --agent opencode     # ~/.config/opencode/plugin/tracekit.js
    tracekit init --dev --agent kilo         # ~/.config/kilo/plugin/tracekit.js (project: .kilo/plugin/tracekit.js)
    tracekit init --dev --agent goose        # ~/.agents/plugins/tracekit/hooks/hooks.json
    tracekit init --dev --agent qwen         # ~/.qwen/settings.json ($QWEN_HOME/settings.json)
    tracekit init --dev --agent droid        # ~/.factory/hooks.json
    tracekit init --dev --agent antigravity  # ~/.gemini/config/hooks.json (project: .agents/hooks.json)
    tracekit init --dev --agent crush        # ~/.config/crush/crush.json (project: crush.json)
    tracekit init --dev --agent devin        # ~/.config/devin/config.json (project: .devin/hooks.v1.json)
    tracekit init --dev --agent cline        # ~/Documents/Cline/Hooks/<event> (project: .clinerules/hooks/<event>)
    tracekit init --dev --agent copilot      # ~/.copilot/hooks/tracekit.json (project: .github/hooks/tracekit.json)
    tracekit init --dev --agent codebuddy    # ~/.codebuddy/settings.json (project: .codebuddy/settings.json)
    tracekit init --dev --agent jcode        # the [hooks] table of ~/.jcode/config.toml ($JCODE_HOME/config.toml)
    tracekit init --dev --agent kiro         # ~/.kiro/hooks/tracekit.json (project: .kiro/hooks/tracekit.json)
    tracekit init --dev --agent interpreter  # ~/.openinterpreter/hooks.json (project: .openinterpreter/hooks.json)
    tracekit init --dev --agent pi           # ~/.pi/agent/extensions/tracekit.ts (project: .pi/extensions/tracekit.ts)
    (add --project to write the project-level file instead; not for jcode, which reads its user config only)

Each harness's hook payload is translated into the Claude Code hook shape, then handled by tracekit.hook: the same
policy gate before the tool runs (deny blocks, ask holds for approval), the same signed events, the same transcript
prefix hashing where the harness passes a transcript path. Only the reply to the harness differs.

Tool names are mapped onto Tracekit's policy vocabulary so the default rules apply unchanged:

    harness            -> Tracekit
    Codex   Bash, write_stdin, apply_patch, mcp__s__t     Bash, Bash (command = chars; typed text checked as Devin's
                                                          write_to_process is), Edit (paths: every file the patch adds,
                                                          updates, deletes or moves to), mcp__s__t;
            view_image, and spawn_agent, multi_agent_v1send_input (send_input) or any other call with `items` (v2's
            collaboration tools too) with file items (local_image, local_audio, skill, any with a path or a file:
            image_url), as a Read of each file (0.169.0 recorded); wait_agent and a call without items by name
    Open Interpreter  Codex's (a Codex fork, 0.0.61 recorded): Bash (its exec_command), apply_patch (the patch in
            `command`), mcp__s__t, view_image, spawn_agent and send_input, decided as Codex's are; under a non-native
            harness, Claude Code's tools as Claude Code's, and bash, exec_shell, write, write_file, edit, edit_file,
            read, read_file, ReadMediaFile, glob, grep as Bash, Write, Edit, Read, Glob, Grep, and list_dir with only
            a path as LS; a Read, Write, Edit or LS on every path it names (path, file_path, filePath); get_goal,
            grep_files, file_search and other tools by name. A call from Code
            Mode's exec has an exec-<uuid> call id
    Cursor  Shell, Read, Write, Grep, Delete, MCP:t   Bash, Read, Write, Grep, Edit, mcp__cursor__t (its hook sends an
            edit as a Write of the file); its transcripts' StrReplace, ApplyPatch, EditNotebook, search_replace, write,
            delete_file, edit_notebook -> Edit, Edit (all patch file headers in paths), NotebookEdit, Edit, Write, Edit,
            NotebookEdit; Fetch (url) and List (file_path, ignore), with nothing else sent, -> WebFetch, LS;
            WriteShellStdin, whose payload lacks the text it types, is denied in the hook
    Gemini  run_shell_command, read_file, read_many_files, write_file, replace, glob, search_file_content,
            list_directory, web_fetch, google_web_search
            -> Bash, Read, Read, Write, Edit, Glob, Grep, LS, WebFetch, WebSearch (every path a file tool reads, under
            any release's name for it, in file_path or paths: file_path, absolute_path, dir_path, path, and
            read_many_files' paths and include)
    goose   shell, write, edit, tree, read_image, <extension>__<tool>
            -> Bash, Write, Edit, LS, Read (WebFetch for an http(s) source), mcp__<extension>__<tool> (goose's
            payload names its event `event` and its
            working directory `working_dir`, and sends no tool result or error text: see docs/limits.md)
    Qwen Code (a Gemini CLI fork) sends Claude Code's payloads and names its events as Claude Code does, with Gemini's
            tool names and its own edit, grep_search, agent, and cron_create with a `gate` -> Edit, Grep, Task, Bash
            (command = the gate)
    Droid   Execute, Create, ApplyPatch, FetchUrl -> Bash, Write, Edit (all patch file headers in paths), WebFetch
    agy     run_command, view_file, write_to_file, replace_file_content, multi_replace_file_content, list_dir,
            find_by_name, grep_search, read_url_content, search_web, invoke_subagent, manage_task send_input
            -> Bash (BypassSandbox as dangerouslyDisableSandbox), Read, Write, Edit, Edit, LS, Glob, Grep, WebFetch,
            WebSearch, Task, Bash (command = Input, checked as typed text) (each decided on the argument the tool
            itself reads); 1.5's read_file, edit_file and write_file -> Read, Edit, Write (on `Path`);
            send_command_input and run_workflow are denied in the hook (their arguments aren't read)
    Kilo    OpenCode's tools, names and arguments, and OpenCode's plugin; its own background_process, notebook_read,
            notebook_edit, send_file, generate_image -> Bash, Read, NotebookEdit, Read, Write (decided on their `path`;
            generate_image with an `image` as a Read of it and the `path`); notebook_execute is blocked in the hook
    Crush   bash, view, write, edit, multiedit, lsp_replace_symbol, lsp_rename, ls, grep, glob, fetch, download,
            mcp_<server>_<tool>
            -> Bash, Read, Write, Edit, Edit, Edit, Edit, LS, Grep, Glob, WebFetch, Write, mcp__<server>_<tool>
            (lsp_rename, ls, grep and glob decided on the `path` they read; its payload is Claude Code's shape);
            agent, agentic_fetch, agent_dispatch, agent_send and Docker MCP Gateway's code-mode tools are denied in the
            hook (the calls they make run no hooks), and so is a built-in tool's input with argument names Crush may
            read otherwise
    Devin   exec, write_to_process, read, write, edit, apply_patch, grep, glob, webfetch, mcp__s__t
            -> Bash, Bash (command = all its text), Read, Write, Edit (every path under a key ending in path, paths or
            file, case and _ ignored), Edit (all patch and diff file headers in paths), Grep, Glob, WebFetch, mcp__s__t
            (its payload is Claude Code's shape); a read, write, edit, apply_patch or webfetch with nothing to decide
            it on, or a url spelled other than `url`, is denied in the hook; init turns off its reading of Claude
            Code's hooks, which would decide each call a second time
    Cline   run_commands, read_files, editor, apply_patch, fetch_web_content
            -> Bash (every command line, one per line, in any shape Cline takes), Read (every file), Edit (its `path`;
            it creates a missing file), Edit (every file the patch names), WebFetch (every URL); a call Tracekit can't
            read a command, file or URL from is denied. Its hook blocks by answering a cancel, which stops Cline's
            task; the VS Code extension's payload carries no call id
            The legacy VS Code extension (what the stable VSIX runs for nearly all users): execute_command,
            read_file, write_to_file, new_rule, replace_in_file, list_files, search_files, list_code_definition_names,
            web_fetch, browser_action (with a url), web_search, use_mcp_tool, access_mcp_resource, attempt_completion
            (with a command, which it runs with no hook: decided where a record holds it)
            -> Bash, Read, Write, Write, Edit, LS, Grep, Grep, WebFetch, WebFetch, WebSearch, mcp__<server>__<tool>,
            mcp__<server>__access_mcp_resource, Bash (each argument the text its handler reads; every form of a
            command or path it may act on: a Gemini model's fixed command, a workspace hint @name: dropped). Any other
            Cline tool whose input names a path, a command or a URL is cancelled
    Copilot bash, powershell, write_bash, write_powershell, apply_patch, create, edit, str_replace_editor, view, glob,
            grep, rg, web_fetch, task, write_agent, web_search, <server>-<tool>
            -> Bash, PowerShell, Bash and PowerShell (command = the typed input, checked as Devin's
            write_to_process is), Edit (every file the patch adds,
            updates, deletes or moves to), Write, Edit, Read, Write or Edit (by its command), Read, Glob, Grep, Grep,
            WebFetch, Task, Task, mcp:github-mcp-server/web_search, mcp__<server>-<tool> (Copilot CLI 1.0.107's names;
            an earlier release sends no toolCallId, and its calls are blocked; each file tool decided on the `path`
            or `paths` it reads). The preToolUse payload doesn't say which tools are MCP
            ones, and joins a server's name and its tool's with a `-` either may hold: any other name with a `-` is
            decided as an MCP tool under every split and as an unknown tool, and the strictest decision stands. Every
            custom MCP tool captured on 1.0.107 arrived as <server>-<tool> (server tracekit-alpha's probe_note as
            tracekit-alpha-probe_note), none under a bare name. Copilot turns a space or a dot in either name into
            `-` before the hook sees it (server `tracekit space`, tool `read.note`: tracekit-space-read-note), so a
            rule that names a server or tool with one doesn't match, while the rules on a tool's words do; it cuts
            the joined name at 64 characters, and a name that long is denied in the hook
    CodeBuddy Code sends Claude Code's payloads, event names and tool names; its own NotebookRead and ViewImage
            -> Read (of the path each reads), LibraryUpload decided as an upload of its file, and DeferExecuteTool as
            the call it runs

    OpenHands  terminal, file_editor, apply_patch, glob, grep, MCP tools
            -> Bash (is_input: text typed into the running command, later), Read (view), Write (create) or Edit (the
            rest) on `path`, Edit (every patch file header in paths), Glob, Grep, MCP names as they are; its payload
            is Claude Code's under other keys (event_type, working_dir, message), and tool_input's `kind` is dropped;
            a file_editor with no path or an apply_patch with no file header is denied in the hook

    jcode   bash, read, write, edit, apply_patch, webfetch, mcp__<server>__<tool>, mcp (action call), mcp_call
            -> Bash, Read, Write, Edit, Edit (every file a Codex patch header or a unified diff's ---/+++ names),
            WebFetch, mcp__<server>__<tool> as named, and for mcp and mcp_call mcp__<server>__<tool> with the call's
            `arguments`; its payload is environment variables (JCODE_HOOK_*) and the full input on stdin (jcode_payload).
            batch is decided as a call of its own: each call in it reaches its own pre_tool gate under its own name

    Kiro    execute_bash, execute_pwsh, read_file, fs_write, fs_append, str_replace, delete_file, list_directory,
            file_search, grep_search, web_fetch, remote_web_search, invoke_sub_agent, mcp_<server>_<tool>
            -> Bash, Bash, Read, Write, Write, Edit, Edit (its targetFile), LS, Glob, Grep, WebFetch, WebSearch, Task,
            mcp__<server>_<tool> (Kiro joins server and tool with `_`, so a server name with `_` in it can't be split
            off); each file tool is decided on the path it reads, and a file, shell or fetch call without it is denied

    Pi      bash, powershell, read, write, edit, grep, find, ls, mcp__<server>__<tool>
            -> Bash, PowerShell (as Claude Code's), Read, Write, Edit, Grep, Glob, LS (each on the path it reads,
            resolved as Pi resolves it; grep, find and ls default to the session's folder), MCP names as they are;
            a codemode script's calls each reach the extension's tool_call under their own name

What each harness exposes decides what Tracekit can see: Gemini CLI, Droid, Devin, OpenHands, jcode, Cline's VS Code
extension and Kiro CLI do not give tool calls an id before they run, so pre and post events are paired by (tool,
arguments) in order (jcode's by its 16 KB copy of the input, the only one both of its events carry), and Antigravity
CLI's by (step index, tool, arguments); Cursor and Qwen Code report failures through postToolUseFailure, OpenHands
with is_error in its tool_response, and jcode with JCODE_HOOK_STATUS=error.
This module's v1 hooks record what the model said for none of them (harness_reasoning=False). The v2 hooks
(tracekit.integrations.harness_hooks) record it for Codex, Gemini CLI, Qwen Code, Open Interpreter, Cursor and Crush,
and never for the rest."""
import contextlib
import hashlib
import io
import json
import ntpath
import os
import posixpath
import re
import shlex
import sys
import threading
import urllib.parse

from . import __version__, hook as H
from .core import canon, one_line, subagent_id
from .locking import lock_file, unlock_file
from .policy2.classes import _CI_WORKFLOW, PATH_KEYS, first, fs_forms

# each harness, with the agent name its runs record: the one list init, uninstall and doctor take theirs from
AGENT_NAMES = {"codex": "codex", "cursor": "cursor", "gemini": "gemini-cli", "opencode": "opencode", "kilo": "kilo",
               "goose": "goose", "qwen": "qwen-code", "droid": "droid", "antigravity": "antigravity", "crush": "crush",
               "devin": "devin", "cline": "cline", "gptme": "gptme", "openhands": "openhands",
               "copilot": "copilot", "codebuddy": "codebuddy-code", "jcode": "jcode", "kiro": "kiro-cli",
               "interpreter": "open-interpreter", "openclaw": "openclaw", "pi": "pi"}
HARNESSES = tuple(AGENT_NAMES)
V2_MODULE = "tracekit.integrations.harness_hooks"
CURSOR_SAID = ("afterAgentThought", "afterAgentResponse")   # Cursor's events with what its model said (v2 records them)


# Copilot CLI 1.0.107's own tools. bash, apply_patch, view, glob, rg, web_fetch, task and web_search are as its
# preToolUse payloads name them (the tools it gives a GPT model); the others, which it gives other models, and every
# tool's arguments are as its bundle parses them (cli-main.js: view {path}, create {path, file_text}, edit and
# str_replace {path, old_str, new_str}, glob and grep {pattern, paths: a string or a list}, write_bash and
# write_powershell {shellId, input}). web_search is a tool of its built-in MCP server (its preMcpToolCall payload:
# serverName github-mcp-server), sent under its bare name; write_agent messages a sub-agent, as task starts one
COPILOT_TOOLS = {
    "bash": "Bash", "write_bash": "Bash", "powershell": "PowerShell", "write_powershell": "PowerShell",
    "apply_patch": "Edit", "edit": "Edit", "str_replace": "Edit", "create": "Write", "view": "Read",
    "glob": "Glob", "grep": "Grep", "rg": "Grep",
    "web_fetch": "WebFetch",
    "web_search": "mcp:github-mcp-server/web_search",
    "task": "Task", "write_agent": "Task",
}
COPILOT_EDITOR = {"view": "view", "create": "create"}   # str_replace_editor's commands; any other edits the file
COPILOT_PATH_TOOLS = ("view", "create", "edit", "str_replace")   # they read `path`
COPILOT_SEARCH_TOOLS = ("glob", "grep", "rg")   # they read `paths`
COPILOT_EVENTS = {"preToolUse": 600, "postToolUse": 30, "postToolUseFailure": 30}   # each with its hook's timeout, s
COPILOT_NAME_MAX = 64   # Copilot cuts a longer MCP tool name to this many characters
GEMINI_TOOLS = {"run_shell_command": "Bash", "read_file": "Read", "read_many_files": "Read", "write_file": "Write", "replace": "Edit",
                "glob": "Glob", "search_file_content": "Grep", "grep_search": "Grep", "list_directory": "LS",
                "web_fetch": "WebFetch", "google_web_search": "WebSearch", "save_memory": "Memory"}
# Qwen Code keeps Gemini CLI's names, except where it renamed a tool (its docs: tools/file-system, tools/introduction)
# (monitor runs its `command` in a shell, as run_shell_command does; notebook_edit writes `notebook_path`)
QWEN_TOOLS = {**GEMINI_TOOLS, "edit": "Edit", "grep_search": "Grep", "web_search": "WebSearch", "todo_write": "TodoWrite",
              "agent": "Task", "monitor": "Bash", "notebook_edit": "NotebookEdit"}
# each release's name for the path a Gemini CLI or Qwen Code file tool reads: Gemini CLI renamed read_file's
# absolute_path to file_path, the directory tools' path to dir_path and read_many_files' paths to include; Qwen Code
# kept the old names
GEMINI_PATH_ARGS = ("file_path", "absolute_path", "notebook_path", "dir_path", "path")
# a URL in Gemini CLI's web_fetch prompt: its scheme in any case (WHATWG URL parsing), up to a character JavaScript's
# \s matches (the prompt is split on them)
WEB_FETCH_URL = re.compile(r"https?://[^\t\n\v\f\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+", re.I)
# JavaScript's whitespace, as its regex \s and trim() read it (Python's \s also takes \x1c-\x1f and \x85): what trim()
# takes off a string's ends, as str.strip(JS_SPACE) does, in linear time
JS_SPACE = "\t\n\v\f\r \u00a0\u1680" + "".join(map(chr, range(0x2000, 0x200b))) + "\u2028\u2029\u202f\u205f\u3000\ufeff"
# Cursor's hooks name a call by what it does on the computer: an edit by any of its tools reaches preToolUse as a Read and
# then a Write of the whole file (file_path, content).
# A Delete is an Edit, as a Codex patch's Delete File is: the file rules (a credentials file, the transcripts) read it
CURSOR_TOOLS = {"Shell": "Bash", "Read": "Read", "Write": "Write", "Grep": "Grep", "Delete": "Edit", "Task": "Task", "Edit": "Edit"}
# Its transcripts name the model's edit tools (Cursor 3.29.15): StrReplace, EditNotebook, and an older prompt's
# search_replace, write, delete_file and edit_notebook, each with the argument its file is in. Cursor refuses a call
# without a string there; Tracekit then leaves the name unmapped, an unknown tool, as it does an ApplyPatch with no
# file header, rather than decide an edit of no file
CURSOR_EDITS = {"StrReplace": ("Edit", "path"), "search_replace": ("Edit", "file_path"), "write": ("Write", "file_path"),
                "delete_file": ("Edit", "target_file"), "EditNotebook": ("NotebookEdit", "target_notebook"),
                "edit_notebook": ("NotebookEdit", "target_notebook")}
CURSOR_PATH_ARGS = ("file_path", "path", "target_file", "filePath", "target_notebook")
# Fetch and List as its preToolUse hook sends them (createToolInput in Cursor 3.32.25's cursor-agent-exec and agent CLI
# 2026.12.02): a WebFetch of `url`, an LS of `file_path` (with the `ignore` it also sends). A call without a non-empty
# string there, a Fetch of a url that isn't http(s), or one with an argument its hook doesn't send, stays an unknown
# tool
CURSOR_READS = {"Fetch": ("WebFetch", ("url",)), "List": ("LS", ("file_path", "ignore"))}
# OpenCode 2.x names bash `shell` and task `subagent`, and its read, write and edit read `path` (1.x: `filePath`); its
# experimental_image_generate writes `path`, and reads its `images` as Kilo's generate_image reads `image` (tool())
OPENCODE_TOOLS = {"bash": "Bash", "read": "Read", "write": "Write", "edit": "Edit", "apply_patch": "Edit",
                  "patch": "Edit", "glob": "Glob", "grep": "Grep", "webfetch": "WebFetch", "websearch": "WebSearch",
                  "task": "Task", "todowrite": "TodoWrite", "shell": "Bash", "subagent": "Task",
                  "experimental_image_generate": "Write"}
# goose's hooks guide, Tool Input Keys: the path a tool itself reads decides, as for OpenCode (read_image reads
# `source`, not `path`: a decoy `path` beside it must not move the decision)
GOOSE_TOOLS = {"shell": "Bash", "write": "Write", "edit": "Edit", "tree": "LS", "read_image": "Read"}
GOOSE_PATH_ARG = {"write": "path", "edit": "path", "tree": "path", "read_image": "source"}
# harness tools mapped to Bash whose effect comes after their post-tool hook: input typed into another running session
# (Codex's and Open Interpreter's write_stdin, agy's manage_task send_input, Devin's write_to_process), a command left running (Qwen Code's
# monitor, Kilo's background_process) or run later (Qwen Code's cron_create gate); normalise marks their payload
# `later`, and the hook takes no receipt of what they write (tracekit.model_receipt)
LATER = frozenset((("codex", "write_stdin"), ("interpreter", "write_stdin"), ("qwen", "monitor"), ("qwen", "cron_create"),
                   ("antigravity", "manage_task"), ("devin", "write_to_process"), ("kilo", "background_process"),
                   ("copilot", "write_bash"), ("copilot", "write_powershell")))
DROID_TOOLS = {"Execute": "Bash", "Create": "Write", "ApplyPatch": "Edit", "FetchUrl": "WebFetch"}
DROID_EVENTS = ("PreToolUse", "PostToolUse", "UserPromptSubmit", "SessionStart", "SessionEnd")
DROID_V2_EVENTS = DROID_EVENTS + ("SubagentStop",)
# Antigravity CLI's hooks reference (antigravity.google/docs/hooks): each Tracekit key is set from the argument the
# tool itself reads, so a decoy key the model sends beside it never moves the decision. BypassSandbox runs a
# run_command outside agy's terminal sandbox (google-antigravity/antigravity-cli#1304): TK-A003 holds it
# agy 1.5 also has read_file, edit_file and write_file, each on its `Path` (as its stream-json step_update events show
# them), beside the older names
AGY_TOOLS = {"run_command": "Bash", "view_file": "Read", "write_to_file": "Write", "replace_file_content": "Edit",
             "multi_replace_file_content": "Edit", "list_dir": "LS", "find_by_name": "Glob", "grep_search": "Grep",
             "read_url_content": "WebFetch", "search_web": "WebSearch", "invoke_subagent": "Task",
             "read_file": "Read", "edit_file": "Edit", "write_file": "Write"}
AGY_ARGS = {"run_command": {"command": "CommandLine", "dangerouslyDisableSandbox": "BypassSandbox"},
            "view_file": {"file_path": "AbsolutePath"}, "write_to_file": {"file_path": "TargetFile"},
            "replace_file_content": {"file_path": "TargetFile"}, "multi_replace_file_content": {"file_path": "TargetFile"},
            "list_dir": {"file_path": "DirectoryPath"}, "find_by_name": {"file_path": "SearchDirectory", "pattern": "Pattern"},
            "grep_search": {"file_path": "SearchPath", "pattern": "Query"}, "read_url_content": {"url": "Url"},
            **dict.fromkeys(("read_file", "edit_file", "write_file"), {"file_path": "Path"})}
# agy tools the hook denies until their arguments are read: send_command_input types into a running command, and
# run_workflow (1.5.9) runs a Python script the model wrote, which starts sub-agents; neither's arguments are
# documented, so what they run can't be decided
AGY_BLOCKED = {"send_command_input": "types input into a running command",
               "run_workflow": "runs a Python workflow script, which starts sub-agents"}
# what an agy write or edit puts in its file, for the rules that read a write's text (TK-A061): every string it sends
# but its path, as the Write's content or the Edit's new_string, since agy's names for the text aren't all documented
# (CodeContent, Content, ReplacementContent, ReplacementChunks, ...); _blocked denies a CI workflow write with none.
# lean: an edit's old text (TargetContent) is read too, so an edit that removes a CI line is held as one that adds it
AGY_TEXT = {**dict.fromkeys(("write_to_file", "write_file"), "content"),
            **dict.fromkeys(("replace_file_content", "multi_replace_file_content", "edit_file"), "new_string")}
AGY_HOOK = "tracekit"   # the name Tracekit's hook has in agy's hooks.json, which maps each hook's name to its events
AGY_EVENTS = ("PreToolUse", "PostToolUse")
# Crush's built-in tools (internal/agent/tools/*.go): its payload and event names are Claude Code's, its tool names are
# lower case, and its file tools send `file_path`. download writes its `file_path`, so the file rules decide it as a
# Write, not as a fetch
# lean: a download's URL meets no fetch rule (TK-F002, TK-F012); decide it as a fetch too if a URL rule must see it
CRUSH_TOOLS = {"bash": "Bash", "view": "Read", "write": "Write", "edit": "Edit", "multiedit": "Edit",
               "lsp_replace_symbol": "Edit", "lsp_rename": "Edit", "ls": "LS", "grep": "Grep", "glob": "Glob",
               "fetch": "WebFetch", "download": "Write"}
CRUSH_PATH_TOOLS = ("lsp_rename", "ls", "grep", "glob")   # they read `path`, the directory they search, not `file_path`
# Devin's tools (docs.devin.ai/cli/extensibility/hooks/lifecycle-hooks): its payload and event names are Claude Code's.
# lean: only exec's input (command, shell_id) is documented; read, write and edit are decided on every path under a
# key that may name one, apply_patch on every file a patch or diff header names, write_to_process on its one argument
# besides shell_id (the text it writes), until a recorded session names their fields
DEVIN_TOOLS = {"exec": "Bash", "write_to_process": "Bash", "read": "Read", "write": "Write", "edit": "Edit",
               "apply_patch": "Edit", "grep": "Grep", "glob": "Glob", "webfetch": "WebFetch"}
DEVIN_EVENTS = ("PreToolUse", "PostToolUse", "UserPromptSubmit", "SessionStart", "SessionEnd")
# OpenClaw's built-in tools (recorded on 2026.11.10). exec is Bash unless the Gateway identifies it as Code Mode.
# Pi's built-in tools (1.8.0, dist/core/tools): each file tool reads `path`, which grep, find and ls may leave out (the
# session's folder). powershell (native Windows, opted into in Pi's settings) is decided as Claude Code's PowerShell tool:
# an unknown tool, and also as a shell line where a deny or ask rule reads it (signer/service.py)
PI_TOOLS = {"bash": "Bash", "powershell": "PowerShell", "read": "Read", "write": "Write", "edit": "Edit", "grep": "Grep",
            "find": "Glob", "ls": "LS"}
PI_EVENTS = ("tool_call", "tool_result", "session_start", "session_shutdown", "input")
OPENCLAW_TOOLS = {"exec": "Bash", "read": "Read", "write": "Write", "edit": "Edit", "apply_patch": "Edit",
                  "web_fetch": "WebFetch"}
# a key Devin's read, write or edit may read its path from. Devin is closed source, and its decoder may match a key
# ignoring case, as Go's encoding/json does (K and ſ fold to k and s; so does str.casefold): the key casefolded and
# without `_` ends in path, paths or file
DEVIN_PATH_KEY = re.compile(r"(?:path|paths|file)$")
# a name a shell reads as a variable in an assignment (NAME=value)
SHELL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# a unified diff's file names: --- a/x and +++ b/x (up to a tab, where diff -u puts the time), and diff --git a/x b/x
DIFF_FILE = re.compile(r"^(?:(?:---|\+\+\+) ([^\t\n]+)|diff --git (.+)$)", re.M)


class UnreadableCall(ValueError):
    """A call a harness's mapping can't read on purpose (tool()): its hook blocks it (Cline's; goose's, which its v2
    hook blocks), and tracekit audit reports it as TK-HOOK-BLOCKED; any other ValueError is a bug."""


def _diff_names(name):
    """A unified diff's file name, without git's a/ or b/. git writes a name with a space, a quote, a backslash or a
    byte past ASCII in "…" with C escapes (\\" \\\\ \\t, \\303\\251): both the name with its quotes dropped and the
    unescaped one are decided."""
    names = [name]
    if len(name) > 1 and name[0] == name[-1] == '"':
        names = [name[1:-1]]
        try:
            names.append(name[1:-1].encode("latin-1").decode("unicode_escape").encode("latin-1").decode("utf-8"))
        except (UnicodeError, ValueError, DeprecationWarning):   # a bad escape (\q) warns, or raises under -W error
            pass
    return [re.sub(r"^[ab]/", "", n) for n in names]


def _patch_files(text):
    """Every file a patch in `text` names: Codex's headers (*** Add, Update or Delete File:, *** Move to:) and a unified
    diff's (---, +++, diff --git), in order, each once."""
    return list(dict.fromkeys([f.strip() for f in PATCH_FILE.findall(text)] + [
        n for a, b in DIFF_FILE.findall(text) for f in ([a.strip()] if a else b.split()) if f not in ("", "/dev/null")
        for n in _diff_names(f)]))
# what each of these Devin tools is decided on: a call that sends none of it is denied in the hook (_blocked)
DEVIN_DECIDED_ON = {**dict.fromkeys(("read", "write", "edit"),
                                    "path under a key ending in path, paths or file (case and _ ignored)"),
                    "apply_patch": "file header (*** Add, Update or Delete File:, or a diff's ---, +++ or diff --git)",
                    "webfetch": "url under one key spelled url",
                    "write_to_process": "text under its one argument besides shell_id",
                    "exec": "command under a key spelled command (case ignored)"}
# what Tracekit can't read as it runs in text typed into a live terminal (write_to_process), and in an exec command,
# should Devin type one: a control character, which the line editor acts on (DEL and ^H erase, ^U discards the line,
# ^C drops it, tab completes, ESC starts a key sequence: an arrow recalls history; C1 too), and in typed text interactive
# bash's history expansion: a ! before anything but a blank, a line end, = or ( (bash leaves those), and a ^ starting a
# line (quick substitution). \n ends a line, and so does \r, which tool() reads as \n. exec keeps a tab (a heredoc's)
# lean: exec's ! isn't denied (git commit -m 'fix!', wait $!): an exec Devin types into bash may expand one
TYPED = {"write_to_process": re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]|!(?![ \t\n=(])|^[ \t]*\^", re.M),
         "exec": re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")}
# Typed text a terminal hasn't finished reading: a line with no line end yet, one ended by a backslash, or a quote,
# backquote, heredoc, $( or ( left open. A shell joins the next call's text into it (`git ` then `push --force origin
# main`), but the hook can't tell a shell from another program that took the keys (`q` to a pager), so each call is
# decided on its own as before and, under `typed_line`, as the text the shell would read it into: the stricter
# reading stands (typed_line). What stays unfinished once a call ran is kept for the next (keep_typed); a key a line
# editor acts on (Esc, an arrow) adds nothing to it, but one that puts text in it (EDITS) leaves it unknown. Where it
# is kept: per session and per terminal, under the
# field each tool names its terminal by: Codex's (and Open Interpreter's) exec session, Devin's shell (in any case), agy's background task,
# Copilot's shell
TYPED_INTO = {("codex", "write_stdin"): "session_id", ("interpreter", "write_stdin"): "session_id",
              ("devin", "write_to_process"): "shell_id",
              ("antigravity", "manage_task"): "TaskId", ("copilot", "write_bash"): "shellId",
              ("copilot", "write_powershell"): "shellId", ("openclaw", "process"): "sessionId"}
LINE_END = re.compile(r"[\n\x0f\x04]")   # a line end, readline's Ctrl-O (operate-and-get-next), a ^D that flushes
# keys alone, which a line editor acts on: control characters and the escape sequences an arrow or a function key sends
KEYS = re.compile(r"(?:\x1b(?:\[[0-?]*[ -/]*[@-~]|O[ -~])?|[\x00-\x09\x0b-\x1f\x7f-\x9f])+")
# keys alone that put text the hook can't read into the line (completion, history recall or search, a yank): Tab, Up,
# Down, Page Up and Down, Ctrl-P, -N, -R, -S and -Y (an Alt- key, Esc and a letter, is no key alone: KEYS). The line
# then holds UNKNOWN, a NUL no shell reads (bash's strings end there), so the line an Enter runs is held as unread
# (TK-SHELL-PARSE) until a ^C drops it
EDITS = re.compile(r"\t|\x1b(?:\[[0-9;]*[AB]|\[[56](?:;[0-9]*)?~|O[AB])|[\x0e\x10\x12\x13\x19]")
UNKNOWN = "\x00"
CONTINUED = re.compile(r"(?<!\\)(?:\\\\)*\\\n\Z")   # a backslash before the last line end
OPEN = ("unterminated", "not terminated", "missing )")   # the parse errors of a construct the next line continues
# past 64 KiB of unfinished text, its start is dropped, but the line kept is still past what the policy reads (it
# holds the next call, TK-OVERSIZE), so nothing dropped reads as gone
MAX_TYPED = (1 << 16) + 1
NO_TEXT = re.compile(r"[\x03\x04\n]*")   # only ^C, ^D or line ends: an interrupt or an end of input, no text
# what a line typed into a running shell (write_to_process) may set or replay there that changes what a later line
# runs, which the policy, deciding one call at a time, can't see: history replay (fc; history -s, -r or -n), an alias
# defined, a key binding, a trap, a loaded builtin, the exec builtin (it can make the shell read commands from a file, or
# replace it), a shell option (set -o, +H …; shopt), a hashed path, a sourced file, a function, and the variables bash
# runs at each prompt (PROMPT_COMMAND, PS0 to PS4), finds commands by (PATH, BASH_ENV, BASH_CMDS: hash's table), or
# expands aliases from (BASH_ALIASES), or the loader loads code by, and a nameref (declare, typeset or local -n), which
# sets a variable under another name
# lean: exec isn't read so (a script there sources a venv or defines a function), though Devin may run it in that shell
SHELL_STATE = {"fc", "bind", "trap", "enable", "exec", "shopt", "hash", "source", "."}
# Also HOME, XDG_CONFIG_HOME and a harness's own home or config variable (as engine._SETTINGS_VARIABLE): a harness a
# later line starts would read settings other than the person's (one a line sets for its own command is TK-A070's)
STATE_VARS = re.compile(r"(?:PROMPT_COMMAND|PS[0124]|PATH|BASH_ENV|BASH_CMDS|BASH_ALIASES|LD_PRELOAD|LD_LIBRARY_PATH|"
                        r"LD_AUDIT|DYLD_\w+|HOME|USERPROFILE|XDG_CONFIG_HOME|(?:CLAUDE|CODEX|GEMINI|QWEN|OPENCODE|KILO|"
                        r"KILOCODE|GOOSE|FACTORY|DROID|ANTIGRAVITY|AGY|CRUSH|DEVIN|HERMES|CLINE|OPENHANDS|CURSOR|COPILOT|"
                        r"CODEBUDDY)_\w*(?:HOME|CONFIG|SETTING|DIR|PROFILE|SIMPLE|PLUGIN|PATH|ROOT|DATA)\w*)(?:$|[\[=+])")
# OpenHands' tools (software-agent-sdk openhands-tools): tool_input is the Action's model_dump(), with a `kind` key and
# every optional field (null when unset); file_editor's tool name depends on its `command` (tool())
# the gemini preset's file tools (openhands/tools/gemini) read `file_path`, list_directory `dir_path`
OPENHANDS_TOOLS = {"terminal": "Bash", "apply_patch": "Edit", "glob": "Glob", "grep": "Grep", "write_file": "Write",
                   "edit": "Edit", "read_file": "Read", "list_directory": "LS"}
OPENHANDS_PATH_ARG = {"file_editor": "path", "write_file": "file_path", "edit": "file_path", "read_file": "file_path",
                      "list_directory": "dir_path"}
# task (TaskToolSet, in the CLI's default tools) and delegate (DelegateTool) run a sub-conversation with
# hook_config=None for the built-in agents (tools/task/manager.py, delegate/impl.py): its calls run no hook
OPENHANDS_SUBAGENTS = ("task", "task_tool_set", "delegate")
# what the terminal sends as keystrokes, not a command, even with is_input false (terminal/interface.py
# SUPPORTED_SPECIAL_KEYS and parse_ctrl_key; tmux_terminal.send_keys): matched on the text stripped and upper-cased
OPENHANDS_KEYS = re.compile(r"ENTER|TAB|BS|ESC|UP|DOWN|LEFT|RIGHT|HOME|END|PGUP|PGDN|(?:C-|CTRL[-+])[A-Z]")
# a key typed in a terminal command: a control character, a tab too (Tab completes the word before it in interactive
# bash: ~/.ss<TAB>authorized_keys is ~/.ssh/authorized_keys), as in TYPED["write_to_process"] but without its history
# parts, since the terminal starts bash with `set +H`; \n ends a line, and only it
OPENHANDS_KEY_CHAR = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
# a line bash continues on the next call: it ends in an odd number of backslashes (the terminal sends Enter after it)
OPENHANDS_OPEN_LINE = re.compile(r"(?<!\\)(?:\\\\)*\\$")
OPENHANDS_EVENTS = ("PreToolUse", "PostToolUse", "UserPromptSubmit", "SessionStart", "SessionEnd")
# HookConfig reads hooks.json in three forms: {"hooks": {...}}, or the event map itself with Claude Code's names, or with
# its own field names (HookConfig.save's); a file with both names for one event doesn't load (_normalize_hooks_input)
OPENHANDS_FIELDS = {ev: re.sub(r"(?<!^)(?=[A-Z])", "_", ev).lower() for ev in (*OPENHANDS_EVENTS, "Stop")}
# what each of these OpenHands tools is decided on: a call that sends none of it is denied in the hook (_blocked)
OPENHANDS_DECIDED_ON = {**{t: k for t, k in OPENHANDS_PATH_ARG.items()},
                        "apply_patch": "file header (*** Add, Update or Delete File:)"}
# Codex reads a hunk header from the line with its Unicode whitespace trimmed (codex-rs/apply-patch), so one may be indented
# lean: an indented header line inside an Update hunk is context to Codex but a path here: decided too, never missed
PATCH_FILE = re.compile(r"^[^\S\n]*\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+)$", re.M)
OPENCODE_PATH_ARG = {"read": "filePath", "write": "filePath", "edit": "filePath", "glob": "path", "grep": "path",
                     "experimental_image_generate": "path"}
# OpenCode's patch parser takes any header line starting with the marker and trims the rest as JS trim() does
OPENCODE_PATCH_FILE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to):(.*)$", re.M)
# an experimental_image_generate image OpenCode downloads rather than reads (readImage's /^https?:\/\//i)
IMAGE_URL = re.compile(r"https?://", re.I)
# Kilo Code is built on OpenCode and loads the same plugin. Its tools are OpenCode's, with the same names and arguments,
# plus its own; those that run a command, read or write a file or fetch a URL are mapped here
# (packages/opencode/src/kilocode/tool): browser_open on its `url`, repo_clone on the URL it clones (tool()).
# agent_manager stays an unknown tool: it starts or prompts Agent Manager sessions with a prompt, names, branches and
# a model, and names no file, command or URL; each session's own calls run the plugin's hooks
KILO_TOOLS = {**OPENCODE_TOOLS, "background_process": "Bash", "notebook_read": "Read", "notebook_edit": "NotebookEdit",
              "send_file": "Read", "generate_image": "Write", "browser_open": "WebFetch", "repo_clone": "WebFetch"}
# kilo_memory_save's files (kilo-memory's storage/paths.ts and tool.ts): a remember writes project.md, a correct
# corrections.md, and a forget edits all three, in $XDG_DATA_HOME/kilo/memory/<project>-<hash>/, which later sessions
# read back; a skip writes nothing (an unknown tool)
# lean: the <project>-<hash> folder (a sha1 of the project's root) isn't worked out; the path is the memory folder's
KILO_MEMORY = "~/.local/share/kilo/memory/"
KILO_MEMORY_FILES = {"remember": ("project.md",), "correct": ("corrections.md",),
                     "forget": ("project.md", "environment.md", "corrections.md")}
KILO_PATH_ARG = {**OPENCODE_PATH_ARG, **dict.fromkeys(("notebook_read", "notebook_edit", "send_file", "generate_image"),
                                                      "path")}
# Kilo's notebook_execute (VS Code, experimental.native_notebook_tools) runs a cell in the live kernel: the cell's code
# is in the notebook, not the call, so no rule reads it, and the hook blocks the tool (kilocode/tool/notebook-host.ts)
KILO_BLOCKED = ("notebook_execute",)
# the harnesses that load Tracekit's OpenCode plugin: their tool names and the argument each file tool reads
PLUGIN_TOOLS = {"opencode": (OPENCODE_TOOLS, OPENCODE_PATH_ARG), "kilo": (KILO_TOOLS, KILO_PATH_ARG)}
# Cline's tools that run a command, read or write a file or fetch a URL (sdk/packages/core/src/extensions/tools). Its
# PreToolUse hook sees a call before Cline checks the input against the tool's schema, which takes several shapes
# (schemas.ts: run_commands a list, one command, {command, args} run without a shell, or cmd; read_files files, paths
# or file_paths, as strings or {path | file_path | filePath}): every command or file in any of them is decided
CLINE_TOOLS = {"run_commands": "Bash", "read_files": "Read", "editor": "Edit", "apply_patch": "Edit",
               "fetch_web_content": "WebFetch"}
# Cline's legacy VS Code extension, the bundle the stable VSIX runs for nearly all users (CHANGELOG 4.1.0; source: the
# legacy-extension branch): the tools whose handler runs PreToolUse (ToolHookUtils.runPreToolUseIfEnabled), by their
# classic names (shared/tools.ts), each parameter the string the handler reads. The file tools are decided on their
# path, browser_action on the URL it opens, use_mcp_tool and access_mcp_resource (None) as
# mcp__<server_name>__<tool_name> and mcp__<server_name>__access_mcp_resource; attempt_completion, which runs its
# `command` with no hook (docs/limits.md), as that command where a record holds one (tracekit audit of a history)
CLINE_LEGACY = {"execute_command": "Bash", "read_file": "Read", "write_to_file": "Write", "new_rule": "Write",
                "replace_in_file": "Edit", "list_files": "LS", "search_files": "Grep",
                "list_code_definition_names": "Grep", "web_fetch": "WebFetch", "browser_action": "WebFetch",
                "web_search": "WebSearch", "use_mcp_tool": None, "access_mcp_resource": None,
                "attempt_completion": "Bash"}
# a multi-root workspace hint the legacy extension drops before it acts: `@name:` before a path (parseWorkspaceInlinePath)
# or before a one-line command (ExecuteCommandToolHandler), the rest JS-trimmed
CLINE_HINT = {"path": re.compile(r"@[^:]+:([^\n\r\u2028\u2029]*)"),
              "command": re.compile(r"@\w+:([^\n\r\u2028\u2029]+)", re.A)}
# what the legacy extension does to a Gemini model's command before it runs it (applyModelContentFixes)
CLINE_GEMINI = (("&gt;", ">"), ("&lt;", "<"), ("&quot;", '"'), ("&amp;", "&"), ("&apos;", "'"), ("\ufffd", ""))
# a word of an argument's name (snake_case, kebab-case or camelCase) that names a path, a command or a URL: a Cline tool
# Tracekit doesn't know whose input has one is cancelled, not passed undecided
# lean: argument names only; a tool Cline adds that takes a path under another name passes as unknown until mapped
CLINE_TARGET = frozenset(("path", "paths", "file", "files", "filename", "dir", "directory", "cwd", "command", "commands",
                          "cmd", "url", "urls", "uri"))
# no TaskCancel: a cancel, Tracekit's own included, stops a task the person resumes once they approve the held call, in
# the same run; a task left cancelled closes at the signer's idle timeout
CLINE_EVENTS = ("PreToolUse", "PostToolUse", "TaskStart", "TaskComplete", "UserPromptSubmit")
CLINE_FILE = "PreToolUse.ps1" if os.name == "nt" else "PreToolUse"
CLINE_PATH_KEYS = ("path", "file_path", "filePath")
# Kiro CLI's built-in tools (kiro.dev/docs/tools), as hooks receive them on CLI 3.3.0: the V3 ids (execute_pwsh on
# Windows; the 2.x names, shell, read, write, are no hook ids, and a 2.x CLI reads no hook file Tracekit writes). Each
# file tool reads its own key (KIRO_PATH_ARG): delete_file reads `targetFile`, not `path`. A delete is an Edit, as
# Cursor's is: the file rules read it. invoke_sub_agent is a Task: the sub-agent's own calls fire the session's hooks
# (recorded on 3.3.0, in the same session). Its `contextFiles` ([{"path": …}]) reach the sub-agent with no read_file of
# them (recorded): a non-empty list is denied in the hook (_blocked_kiro), and the sub-agent reads what it needs
KIRO_TOOLS = {"execute_bash": "Bash", "execute_pwsh": "Bash", "read_file": "Read", "fs_write": "Write",
              "fs_append": "Write", "str_replace": "Edit", "delete_file": "Edit", "list_directory": "LS",
              "file_search": "Glob", "grep_search": "Grep", "web_fetch": "WebFetch", "remote_web_search": "WebSearch",
              "invoke_sub_agent": "Task"}
KIRO_PATH_ARG = {"read_file": "path", "fs_write": "path", "fs_append": "path", "str_replace": "path",
                 "delete_file": "targetFile", "list_directory": "path", "grep_search": "path"}
# the argument a Kiro call is decided on: a call without it as a string is denied in the hook (_blocked). A listing or
# a search without a path reads the working directory, as Claude Code's LS and Grep do
KIRO_DECIDED_ON = {**{k: v for k, v in KIRO_PATH_ARG.items() if k not in ("list_directory", "grep_search")},
                   "execute_bash": "command", "execute_pwsh": "command", "web_fetch": "url"}
# the code tool's operations recorded on 3.3.0: these read the file they name (lookup_symbols's `path`, the others'
# `file_path`), and pattern_rewrite is decided as an edit of it (`pattern` to `replacement`), though on 3.3.0 it only
# previews ("Always previews — use write tools to apply"; recorded on a folder too: nothing changed). Any other
# operation (an LSP rename, a format) is denied in the hook until it is recorded (_blocked_tool)
KIRO_CODE_READS = ("lookup_symbols", "get_document_symbols", "pattern_search", "find_references", "diagnostics")
KIRO_CODE_EDITS = ("pattern_rewrite",)
KIRO_EVENTS = ("PreToolUse", "PostToolUse", "UserPromptSubmit", "SessionStart", "SessionEnd")
KIRO_OLD = ("Kiro CLI {} doesn't run hook files from .kiro/hooks, which came with CLI V3 (3.0): upgrade Kiro CLI, then "
            "run init again")
CLINE_HEREDOC = re.compile(rf"""(?<![<])<<-?[{JS_SPACE}]*(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_./-]+))""")   # getHeredocDelimiter
# CodeBuddy Code's tools are Claude Code's by name and arguments (its bundled code, @tencent-ai/codebuddy-code
# 2.183.0); of its own, these read a file: each is a Read of the path it reads, never of a decoy beside it
CODEBUDDY_READS = {"NotebookRead": "notebook_path", "ViewImage": "image_path"}
# Codex (0.169.0) and Open Interpreter (0.0.61), recorded: spawn_agent (the hook's name for the model's
# multi_agent_v1_spawn_agent) and send_input (the hook sees its namespace and name joined, multi_agent_v1send_input)
# take `items`; an item of these types names a file (`path`) read into the agent's context. Any call of theirs with
# `items` but a shell, patch or MCP one (the v2 collaboration tools, a renamed one) is read so: each item with a
# `path`, a mention's app:// target too, is a Read of it, and a file item without one is blocked (_blocked)
INTERPRETER_FILE_ITEMS = ("local_image", "local_audio", "skill")
# the shell and file tools each non-native harness adds under other names (0.0.61's add_harness_alias_tools and
# HarnessAliasHandler): exec_shell runs handle_bash, as bash does; ReadMediaFile reads `path` into the model's context.
# deepseek-tui's list_dir lists the folder its ReadArgs `path` names (handle_deepseek_list_dir, core/src/tools/handlers/
# harness_aliases.rs:3060 in 0.0.61, :3077 in 0.0.70). Its grep_files and file_search search the working folder and
# read no path (DeepSeekGrepArgs, DeepSeekFileSearchArgs), so they stay unknown tools: a `path` the model sends them
# isn't what they read
INTERPRETER_TOOLS = {"bash": "Bash", "exec_shell": "Bash", "write": "Write", "write_file": "Write", "edit": "Edit",
                     "edit_file": "Edit", "read": "Read", "read_file": "Read", "ReadMediaFile": "Read",
                     "glob": "Glob", "grep": "Grep", "list_dir": "LS"}
# the spellings its Read, Write and Edit handlers take a path under (serde aliases on ReadArgs, WriteArgs, EditArgs)
INTERPRETER_PATH_KEYS = ("path", "file_path", "filePath")
# jcode's tools (crates/jcode-app-core/src/tool): file tools read `file_path`, apply_patch `patch_text` (a call named
# `patch` reaches the hook as apply_patch). open, browser and mcp_search stay unmapped: unknown tools, flagged, their
# whole arguments read by the policy
JCODE_TOOLS = {"bash": "Bash", "read": "Read", "write": "Write", "edit": "Edit", "apply_patch": "Edit",
               "webfetch": "WebFetch"}
# its hook events (JCODE_HOOK_EVENT) Tracekit records, as Claude Code names them; turn_start and turn_end carry no prompt
JCODE_EVENTS = {"pre_tool": "PreToolUse", "post_tool": "PostToolUse", "session_start": "SessionStart",
                "session_end": "SessionEnd"}


def _each(v, *keys):
    """v's items: v itself, or the items of the list it is; for an object and `keys`, those of each of them it has."""
    if isinstance(v, dict) and keys:
        return [x for k in keys if k in v for x in _each(v[k])]
    return v if isinstance(v, list) else [v]


def _cline_commands(v):
    """The commands a run_commands input runs, each in its own shell, as Cline reads it (helpers.ts
    normalizeRunCommandsInput, definitions.ts coalesceAdjacentStringHeredocs): `commands` (a list or one), else
    `command` (with `args` a list of strings, an argv run without a shell; with no such `args`, the line as written),
    else `cmd`; a list, or a string. Adjacent strings are joined only from a here-doc's line to its delimiter's: an
    object entry ends a run of them and runs in a shell of its own."""
    if isinstance(v, dict):
        v = v["commands"] if "commands" in v else [v] if "command" in v else v.get("cmd")
    out, lines = [], []   # lines: the run of plain strings since the last object, which a here-doc may join
    for c in [*(v if isinstance(v, list) else [v]), None]:
        if isinstance(c, str) and c.strip():
            lines.append(c)
            continue
        while lines:
            m, end = CLINE_HEREDOC.search(lines[0]), 0
            if m:
                end = next((i for i, x in enumerate(lines[1:], 1)
                            if x.strip(JS_SPACE) == next(filter(None, m.groups()))), 0)
            out.append("\n".join(lines[:end + 1]))
            lines = lines[end + 1:]
        if c is None:
            continue
        line = c.get("command") if isinstance(c, dict) else None
        if not isinstance(line, str) or not line.strip():
            raise UnreadableCall("a Cline run_commands entry Tracekit can't read as a command")
        args = c.get("args")
        argv = isinstance(args, list) and bool(args) and all(isinstance(a, str) for a in args)
        out.append(shlex.join([line, *args]) if argv else line)   # an argv, else the line as written
    if not out:
        raise UnreadableCall("Cline's run_commands names no command")
    return out


def _cline_paths(v):
    """Every path a read_files entry names: a string, or each of its path keys."""
    return [v] if isinstance(v, str) else [v[k] for k in CLINE_PATH_KEYS if isinstance(v, dict) and k in v]


def _cline_dehinted(v, kind):
    """v, and v without its workspace hint (CLINE_HINT[kind]) when it has one."""
    m = CLINE_HINT[kind].fullmatch(v)
    return [v, m.group(1).strip(JS_SPACE)] if m else [v]


def _cline_legacy(name, ti):
    """A call of Cline's legacy extension (CLINE_LEGACY) -> (tracekit tool name, input), decided on what its handler
    acts on: every form of its command (after a Gemini model's fix, without a workspace hint) or of its path."""
    def text(k):
        v = ti.get(k)
        if v is not None and not isinstance(v, str):
            raise UnreadableCall(f"Cline's {name} sends a {k} Tracekit can't read as text")
        return v or ""
    if name in ("use_mcp_tool", "access_mcp_resource"):
        server, mcp = text("server_name"), text("tool_name") if name == "use_mcp_tool" else name
        if not server or not mcp:
            raise UnreadableCall(f"Cline's {name} names no MCP server or tool")
        if name == "access_mcp_resource":
            return f"mcp__{server}__{name}", {"uri": text("uri")}
        try:   # the arguments the MCP tool gets: JSON.parse of the parameter, as UseMcpToolHandler reads it
            return f"mcp__{server}__{mcp}", _input(json.loads(text("arguments") or "{}"))
        except ValueError:
            raise UnreadableCall("Cline's use_mcp_tool sends arguments that aren't JSON") from None
    if name == "attempt_completion" and not text("command"):   # its result alone: nothing runs
        return name, ti
    if name in ("execute_command", "attempt_completion"):
        fixed = text("command")
        for escaped, char in CLINE_GEMINI:
            fixed = fixed.replace(escaped, char)
        cmds = list(dict.fromkeys(f for c in (text("command"), fixed) for f in _cline_dehinted(c, "command")
                                  if f.strip()))
        if not cmds:
            raise UnreadableCall("Cline's execute_command names no command")
        ti = {k: x for k, x in ti.items() if k not in ("command", "cmd", "commands")}
        return "Bash", dict(ti, **({"command": cmds[0]} if len(cmds) == 1 else {"commands": cmds}))
    if name in ("web_fetch", "browser_action"):
        if text("url"):
            return "WebFetch", ti
        if name == "browser_action":   # a click, a scroll or a close: no URL
            return name, ti
        raise UnreadableCall("Cline's web_fetch names no URL")
    if name == "web_search":
        return "WebSearch", ti
    # a file tool: its `path` (write_to_file, replace_in_file and new_rule read `absolutePath` when it is empty)
    paths = list(dict.fromkeys(f for k in ("path", "absolutePath") for f in _cline_dehinted(text(k), "path") if f))
    if not paths:
        raise UnreadableCall(f"Cline's {name} names no path")
    ti = {k: x for k, x in ti.items() if k != "notebook_path"}   # its own paths decide, never a decoy beside them
    ti.update(file_path=paths[0], paths=paths, **({"pattern": text("regex")} if name == "search_files" else {}))
    return CLINE_LEGACY[name], ti


def _cline_target(v):
    """The first argument name in v, at any depth, with a word in CLINE_TARGET, else None."""
    todo = [v]
    while todo:
        v = todo.pop()
        if isinstance(v, dict):
            for k, x in v.items():
                if CLINE_TARGET & {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", str(k))}:
                    return k
                todo.append(x)
        elif isinstance(v, list):
            todo.extend(v)
    return None


def _unstringified(params):
    """The VS Code extension's tool parameters, whose non-string values it sends JSON-encoded (toStringRecord).
    lean: a string argument that is itself a JSON list or object is read as one; Cline's file and command arguments
    that hold a string are decided as a path or a command line either way"""
    out = {}
    for k, v in (params if isinstance(params, dict) else {}).items():
        try:
            parsed = json.loads(v) if isinstance(v, str) else v
        except ValueError:
            parsed = v
        out[k] = parsed if isinstance(parsed, (list, dict)) else v
    return out


def _named(harness, name):
    """A harness's name for a tool as Tracekit reads it: Devin may match a tool's name ignoring case, as it may an
    argument's (DEVIN_PATH_KEY), so a name that is one of its tools in another case is read as that tool."""
    return name.casefold() if harness == "devin" and name.casefold() in DEVIN_TOOLS else name


def _input(v):
    if isinstance(v, str):
        try:
            v = json.loads(v)
        except ValueError:
            return {"value": v}
    return v if isinstance(v, dict) else ({} if v is None else {"value": v})


def _strings(value):
    """Every string in a JSON value, at any depth."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)


# gptme's watch verbs that run a command (tools/watch.py), each with the watch's own options it takes off the words
WATCH_OPTS = {"run": ("timeout",), "stream": ("timeout",), "until": ("every", "timeout")}


def _gptme_watch(text):
    """The command line gptme's `watch run|until|stream <cmd>` runs with shell=True (tools/watch.py _watch), else None:
    the words after the verb, without the watch's own options (_parse_opts: `--name value` or `--name=value`, a
    --timeout only with a unit), joined by shlex.join."""
    try:
        verb, *rest = shlex.split(text) or [None]
    except ValueError:   # gptme can't split it either, and runs nothing
        return None
    if verb not in WATCH_OPTS:
        return None
    words, i = [], 0
    while i < len(rest):
        key, eq, value = rest[i][2:].partition("=")
        if not eq:
            value = rest[i + 1] if i + 1 < len(rest) and not rest[i + 1].startswith("--") else None
        if rest[i].startswith("--") and key in WATCH_OPTS[verb] and value is not None and (
                key != "timeout" or re.fullmatch(r"\d+(?:\.\d+)?(?:ms|s|m|h)", value.strip())):
            i += 1 if eq else 2
            continue
        words.append(rest[i])
        i += 1
    return shlex.join(words) or None


def _gptme_tool(name, ti):
    args, content, kwargs = ti.get("args"), ti.get("content"), ti.get("kwargs")
    if kwargs is not None:
        if not isinstance(kwargs, dict) or args is not None or content is not None:
            raise UnreadableCall("gptme native calls must carry only a kwargs object")
    elif not isinstance(args, list) or not all(isinstance(arg, str) for arg in args) or not isinstance(content, str):
        raise UnreadableCall("gptme markdown calls must carry an args list and text content")

    if name == "tmux":
        operations = ti.get("operations")
        if not isinstance(operations, list) or not operations or not all(isinstance(op, str) for op in operations):
            raise UnreadableCall("gptme tmux requires the parsed operations")
        commands, pane_input = [], False
        for op in operations:
            parts = op.split(maxsplit=1)
            if len(parts) == 2 and parts[0] == "new-session":
                commands.append(parts[1])
            elif len(parts) == 2 and parts[0] == "send-keys":
                pane = parts[1].split(maxsplit=1)
                if len(pane) != 2:
                    continue   # gptme rejects the missing keys
                keys = pane[1]
                # A pane can already contain partial input or run another program. Inspect the new text and
                # require approval even when it looks harmless.
                pane_input = True
                try:
                    tokens = shlex.split(keys)
                except ValueError:
                    tokens = [keys]
                commands.append("".join({"Space": " ", "Enter": "\n", "C-m": "\n"}.get(k, k) for k in tokens))
        if commands:
            result = {"commands": commands, "tmux_operations": operations}
            if pane_input:
                result["gptme_tmux_input"] = True
            return "Bash", result
        return name, {"operations": operations}

    if name == "patch_many":
        patches = ti.get("patches")
        if not isinstance(patches, list) or not patches or not all(
                isinstance(p, list) and len(p) == 2 and all(isinstance(v, str) and v for v in p) for p in patches):
            raise UnreadableCall("gptme patch_many requires the prepared patches")
        return "Edit", {"paths": [path for path, _ in patches], "patches": [patch for _, patch in patches]}

    if name == "mcp":
        command = kwargs.get("command") if kwargs is not None else content
        if isinstance(command, str) and command.lstrip().startswith("load"):
            return "mcp__gptme__load", {"command": command}

    if name == "watch":   # run, until and stream start their command and return while it runs (until: again at each
        # poll), so its effects come after the call's post-tool hook
        text = kwargs.get("content") if kwargs is not None else content
        command = _gptme_watch(text) if isinstance(text, str) else None
        if command:
            return "Bash", {"command": command, "run_in_background": True}

    if name in ("shell", "ipython"):
        key = "command" if name == "shell" else "code"
        value = kwargs.get(key) if kwargs is not None else content.strip()
        if name == "shell" and kwargs is None:
            if args:
                raise UnreadableCall("gptme markdown shell takes no positional arguments")
            value = value.removeprefix("$ ")
        if not isinstance(value, str):
            raise UnreadableCall(f"gptme {name} requires text {key}")
        if name == "ipython":
            return name, {key: value}
        result = {"command": value}
        background = kwargs.get("background") if kwargs is not None else None
        if background is True or isinstance(background, str) and background.lower() in ("1", "true", "yes", "on"):
            result["run_in_background"] = True
        return "Bash", result

    if name in ("save", "append", "patch", "read", "morph", "hashline_edit"):
        mapped = {"save": "Write", "append": "Edit", "patch": "Edit", "read": "Read",
                  "morph": "Edit", "hashline_edit": "Edit"}[name]
        if name == "read" and kwargs is None and not args:
            paths = [line.strip() for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        else:
            path = kwargs.get("path") if kwargs is not None else " ".join(args)
            if kwargs is None and name != "read" and path.startswith(("save ", "append ", "patch ")):
                path = path.split(" ", 1)[1]
            paths = [path]
        if not paths or not all(isinstance(path, str) and path for path in paths):
            raise UnreadableCall(f"gptme {name} requires a file path")
        result = {"file_path": os.path.expanduser(paths[0])}
        if name == "read":
            if len(paths) > 1:
                result["paths"] = [os.path.expanduser(path) for path in paths]
        else:
            key = "patch" if name == "patch" else "content"
            native_key = "edit" if name in ("morph", "hashline_edit") else key
            value = kwargs.get(native_key) if kwargs is not None else content
            if not isinstance(value, str):
                raise UnreadableCall(f"gptme {name} requires text {key}")
            result[key] = value
        return mapped, result

    if "." in name:
        server, _, command = name.partition(".")
        try:
            params = kwargs if kwargs is not None else json.loads(content)
        except ValueError:
            raise UnreadableCall("gptme MCP call content isn't JSON") from None
        if not server or not command or not isinstance(params, dict):
            raise UnreadableCall("gptme MCP calls require a qualified tool name and an arguments object")
        return f"mcp__{server}__{command}", params
    return name, kwargs if kwargs is not None else ti


def _jcode_dispatch_name(server, called):
    """jcode's `dispatch_name` (crates/jcode-base/src/mcp/tool.rs): each character outside [A-Za-z0-9_] becomes `_`; a
    name over 64 characters is cut to leave room for `_` and the 8 hex digits of the FNV-1a hash of server, NUL, tool."""
    name = re.sub(r"[^A-Za-z0-9_]", "_", f"mcp__{server}__{called}")
    if len(name) > 64:
        h = 0x811c9dc5
        for b in (server + "\0" + called).encode():
            h = (h ^ b) * 0x01000193 & 0xFFFFFFFF
        name = f"{name[:55]}_{h:08x}"
    return name


def _kilo_remote(repository):
    """The URL Kilo's repo_clone clones `repository` from (Repository.parse, packages/core/src/repository.ts): a URL as
    given (a git+ prefix dropped), scp-style [user@]host:path as ssh://, split at its first ':' as git splits it, and
    host/path, GitHub's owner/repo and github:owner/repo as https. One Kilo refuses (a file: URL, or no form it reads)
    is decided as sent.
    lean: KILO_REPO_CLONE_GITHUB_BASE_URL, which moves GitHub's clones to another host, isn't read"""
    s = re.sub(r"/+\Z", "", re.sub(r"#[^\n\r\u2028\u2029]*\Z", "", re.sub(r"\Agit\+", "", repository.strip(JS_SPACE))))
    if "://" in s:
        return s
    gh = re.fullmatch(r"github:([^/\s]+/[^/\s]+)", s)
    if not gh and re.fullmatch(r"(?:[^@/\s]+@)?[^:/\s]+:.+", s):   # git splits scp-style at the first ':'
        host, path = s.split(":", 1)
        return f"ssh://{host}/{path}"
    parts = [p for p in (re.sub(r"\.git\Z", "", x.strip(JS_SPACE)) for x in ("github.com/" + gh[1] if gh else s).split("/"))
             if p]
    if len(parts) >= 2 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        return f"https://{parts[0].lower()}/{'/'.join(parts[1:])}.git"
    return f"https://github.com/{'/'.join(parts)}.git" if len(parts) == 2 else s


def _openclaw_url_path(url, windows):
    # lean: only local file URLs with unambiguous separators; refuse other forms until they can be resolved safely
    try:
        u = urllib.parse.urlsplit(_url_text(url.replace("\\", "/")))
        if u.netloc.lower() not in ("", "localhost") or not u.path.startswith("/") or re.search(
                r"%(?![0-9a-f]{2})|%(?:2f|5c|00)", u.path, re.I):
            return None
        path = urllib.parse.unquote(u.path, errors="strict")
    except ValueError:
        return None
    if windows:
        return path[1:] if re.match(r"^/[A-Za-z]:/", path) else None
    return path


def _openclaw_path(path, cwd, *, file_input=True, decode_url=False):
    """Resolve the tool's path against the workspace the Gateway supplied, never the hook process's directory."""
    if not isinstance(path, str) or not path:
        return None
    if file_input:
        path = path.removeprefix("@")
    paths = ntpath if ntpath.splitdrive(cwd if isinstance(cwd, str) and cwd else path)[0] else posixpath
    if decode_url and path.startswith("file://"):
        path = _openclaw_url_path(path, paths is ntpath)
    elif file_input and (path == "~" or path.startswith("~/") or paths is ntpath and path.startswith("~\\")):
        path = os.path.expanduser(path)
    if not path or "\x00" in path:
        return None
    if paths.isabs(path):
        return paths.normpath(path)
    return paths.normpath(paths.join(cwd, path)) if isinstance(cwd, str) and paths.isabs(cwd) else None


def _openclaw_file_paths(path, cwd, *, patch=False):
    if not isinstance(path, str):
        return []
    if not patch:   # read/write/edit validate inside execute(), after before_tool_call; apply_patch reads its paths as-is
        path = re.sub(r"</arg_value>>+\Z", "", path)
        path = re.sub(r"\.(doc|ppt|xls)(?:odex|codex|xodex|xcodex)\Z", lambda m: f".{m[1].lower()}x", path, flags=re.I)
    resolved = _openclaw_path(path, cwd, decode_url=not patch)
    if not resolved:
        return []
    untagged = path[1:]
    if path.startswith("@") and untagged and untagged != "~" and not (
            untagged.lower().startswith(("~/", "~\\", "file://")) or posixpath.isabs(untagged)
            or ntpath.isabs(untagged)):
        # OpenClaw can keep a literal @ relative path if it or its first directory exists. Decide both readings.
        return [resolved, _openclaw_path("./" + path, cwd)]
    return [resolved]


def _pi_path(path, cwd):
    """The file Pi's tool acts on (resolveToCwd, 1.8.0 utils/paths.js): Unicode spaces read as a space, one leading @
    dropped, Git Bash's /c/x read as C:\\x on Windows, ~ and a file:// URL expanded, then against the session's
    folder."""
    if not isinstance(path, str):
        return None
    path = re.sub(r"[\u00a0\u2000-\u200a\u202f\u205f\u3000]", " ", path).removeprefix("@")
    windows = isinstance(cwd, str) and bool(ntpath.splitdrive(cwd)[0])
    drive = re.fullmatch(r"/(?:mnt/|cygdrive/)?([A-Za-z])(?:/(.*))?", path, re.S) if windows and "\\" not in path else None
    if drive:
        path = f"{drive[1].upper()}:\\" + (drive[2] or "").replace("/", "\\")
    if path == "~" or path.startswith("~/") or windows and path.startswith("~\\"):
        path = os.path.expanduser(path)
    return _openclaw_path(path, cwd, file_input=False, decode_url=path.startswith("file://"))


def _pi_id(tid):
    """Pi's toolCallId as an id the signer takes. An OpenAI Responses provider's is `<call id>|<item id>` and a codemode
    script's call's `<codemode call id>/<n>`, which it refuses: such an id is `pi-` and its SHA-256, the same for the
    call and its result, so they still pair. An empty one is kept: the hook blocks a call with no id."""
    from .integrations.claude_code import ID
    if not isinstance(tid, str) or not tid or ID.fullmatch(tid):
        return tid
    return "pi-" + hashlib.sha256(tid.encode()).hexdigest()[:32]


def _pi_text(result):
    """The text of a Pi tool result's content blocks ({type: "text", text})."""
    content = result.get("content") if isinstance(result, dict) else None
    if not isinstance(content, list):
        return ""
    return "\n".join(b["text"] for b in content if isinstance(b, dict) and isinstance(b.get("text"), str))


_OPENCLAW_NAMED_KEYS = {"enter": "\r", "return": "\r", "tab": "\t", "space": " ", "escape": "\x1b", "esc": "\x1b",
                        "bspace": "\x7f", "backspace": "\x7f"}
_OPENCLAW_ESCAPE_KEYS = (frozenset(("up down right left home end pageup pgup ppage pagedown pgdn npage "
                                  "insert ic delete del dc btab kpenter").split())
                         | {f"f{i}" for i in range(1, 13)} | {f"kp{c}" for c in "0123456789/*-+."})


def _openclaw_ctrl(char):
    if char == "?":
        return "\x7f"
    if char == " ":
        return "\x00"
    upper = char.upper()[0]
    return chr(ord(upper) & 31) if "@" <= upper <= "_" else char


def _openclaw_key(key):
    key = key.strip(JS_SPACE)
    if len(key) == 2 and key.startswith("^"):
        control = _openclaw_ctrl(key[1])
        if control != key[1]:
            return control
    modifiers = set()
    while len(key) > 2 and key[1] == "-" and key[0].lower() in ("c", "m", "s"):
        modifiers.add(key[0].lower())
        key = key[2:]
    # OpenClaw's normalizeLowercaseStringOrEmpty (packages/normalization-core/src/string-coerce.ts)
    # trims in normalizeNullableString before lowercasing both the key name and each hex byte.
    name = key.strip(JS_SPACE).lower()
    # lean: render literal keys and fixed controls; escape sequences need only ESC until the guard can model them
    if name in _OPENCLAW_ESCAPE_KEYS or name == "tab" and "s" in modifiers:
        return "\x1b"
    text = _OPENCLAW_NAMED_KEYS.get(name, key)
    if len(text) != 1 or ord(text) > 0xffff:   # OpenClaw sends unknown multi-character tokens literally (UTF-16 length)
        return text
    if "s" in modifiers and "a" <= text <= "z":
        text = text.upper()
    if "c" in modifiers:
        text = _openclaw_ctrl(text)
    return ("\x1b" if "m" in modifiers else "") + text


def _openclaw_key_text(ti):
    """The input sent by send-keys: literal UTF-8 text, encoded bytes, then keys."""
    literal, hex_bytes, keys = (ti.get(k) for k in ("literal", "hex", "keys"))
    literal = "" if literal is None else literal
    hex_bytes = [] if hex_bytes is None else hex_bytes
    keys = [] if keys is None else keys
    if not isinstance(literal, str) or any(not isinstance(v, list) or any(not isinstance(x, str) for x in v)
                                          for v in (hex_bytes, keys)):
        return None
    tokens = [item.strip(JS_SPACE).lower().removeprefix("0x") for item in hex_bytes]
    if not all(re.fullmatch(r"[0-9a-f]{1,2}", item) for item in tokens):
        return None
    try:
        decoded = bytes(int(item, 16) for item in tokens).decode("utf-8")
    except UnicodeDecodeError:
        return None
    typed = "".join(_openclaw_key(key) for key in keys)
    return (literal + decoded + typed).replace("\r", "\n")


_OPENCLAW_FAILURE_STATUSES = frozenset(("error", "failed", "failure", "timeout", "timed_out", "blocked", "denied",
                                      "forbidden", "unavailable", "approval-unavailable", "disabled", "aborted",
                                      "cancelled", "canceled", "killed", "invalid"))


def _openclaw_result_error(result):
    """OpenClaw 2026.11.10's resolveToolResultFailureKind, plus absent results and old hook envelopes."""
    if result is None:
        return "OpenClaw did not supply a tool result"
    if not isinstance(result, dict):
        return None
    if result.keys() == {"error"}:   # plugins installed before the separate error field
        return result["error"]
    details = result.get("details")
    if not isinstance(details, dict):
        return None
    status = details.get("status")
    status = status.strip(JS_SPACE).lower() if isinstance(status, str) else ""
    ok, success, error = details.get("ok"), details.get("success"), details.get("error")
    exit_code = details.get("exitCode")
    bad_exit = status != "completed" and type(exit_code) in (int, float) and 0 < abs(exit_code) < float("inf")
    if isinstance(error, str) and error:
        return error
    if details.get("timedOut") is True:
        return "OpenClaw reported a tool timeout"
    unsuccessful = ok is False or success is False
    if status in _OPENCLAW_FAILURE_STATUSES and (unsuccessful or ok is not True and success is not True):
        return f"OpenClaw reported tool status: {status}"
    if bad_exit:
        return f"OpenClaw reported exit code {exit_code}"
    if unsuccessful or error or isinstance(error, (dict, list)):
        return "OpenClaw reported an unsuccessful tool result"
    return None


def tool(harness, name, ti, *, cwd=None, code_mode=False):
    """-> (tracekit tool name, normalised input)."""
    ti = dict(_input(ti))
    if harness == "gptme":
        return _gptme_tool(name, ti)
    if harness == "openhands":
        if ti.get("kind") == "MCPToolAction" and isinstance(ti.get("data"), dict):   # an MCP call's arguments
            return name, dict(ti["data"])
        ti.pop("kind", None)   # the Action class's name, not an argument
        if name in OPENHANDS_PATH_ARG:
            path = ti.get(OPENHANDS_PATH_ARG[name])
            ti["paths"] = [path] if isinstance(path, str) and path else []
            ti["file_path"] = ti["paths"][0] if ti["paths"] else None
            if name == "file_editor":   # a command that isn't text is denied in _blocked
                c = ti.get("command")
                return {"view": "Read", "create": "Write"}.get(c, "Edit") if isinstance(c, str) else "Edit", ti
        if name == "terminal" and isinstance(ti.get("command"), str):
            # the terminal is interactive (bash in tmux): text typed into the command running, a key, and a line left
            # open run with what comes before or after them, which this call alone doesn't show; the engine holds a
            # call marked `typed` (TK-SHELL-PARSE), and holds an unclosed quote or heredoc as a line it can't read
            # tmux types a command as keys (send_keys literal), so a control character in it is one too: ^U erases what
            # came before it on the line, \r is an Enter (`echo hi\x15git push --force` runs the push), a tab completes
            # the word before it
            c = ti["command"]
            if ti.get("is_input") is True or OPENHANDS_KEYS.fullmatch(c.strip().upper()) or \
                    OPENHANDS_OPEN_LINE.search(c) or OPENHANDS_KEY_CHAR.search(c):
                ti["typed"] = True
        if name == "apply_patch":   # Codex's patch format
            files = [f.strip() for f in PATCH_FILE.findall(str(ti.get("patch") or ""))]
            ti["paths"], ti["file_path"] = files, files[0] if files else None
        return OPENHANDS_TOOLS.get(name, name), ti
    if harness in ("droid", "devin"):
        name, files = _named(harness, name), None
        if name == ("ApplyPatch" if harness == "droid" else "apply_patch"):   # every file a patch header names,
            text = "\n".join(_strings(ti))   # whichever argument holds it
            # Devin's patch format isn't documented: a unified diff's files are decided too
            files = _patch_files(text) if harness == "devin" else [f.strip() for f in PATCH_FILE.findall(text)]
        elif harness == "devin" and name in ("read", "write", "edit"):
            # every path under a key Devin's tool may read (v2 decides the first path key and `paths`, v1 `file_path`
            # and `paths`), so a decoy `file_path` beside the path the tool reads never replaces it
            files = list(dict.fromkeys(f for k in (*PATH_KEYS, "paths", *ti)
                                       if DEVIN_PATH_KEY.search(k.casefold().replace("_", ""))
                                       for f in _strings(ti.get(k)) if f))
        elif harness == "devin" and name == "write_to_process":   # input typed into a running exec shell: the text
            # of its one argument besides shell_id, whatever its name; any other shape is denied in _blocked
            text = [ti[k] for k in ti if k.casefold() != "shell_id"]
            ti["command"] = text[0].replace("\r", "\n") if len(text) == 1 and isinstance(text[0], str) else None
        elif harness == "devin" and name == "exec":   # its command under any spelling Devin's decoder may read (_blocked
            # denies a call that sends a name twice); \r ends a line, should Devin type it into a terminal
            keys = [k for k in ti if k.casefold() == "command"]
            if len(keys) == 1:
                ti["command"] = ti[keys[0]].replace("\r", "\n") if isinstance(ti[keys[0]], str) else ti[keys[0]]
        if files is not None:
            ti["paths"] = files
            ti["file_path"] = files[0] if files else None
        return (DROID_TOOLS if harness == "droid" else DEVIN_TOOLS).get(name, name), ti
    if harness == "jcode":
        if name == "apply_patch":   # `patch_text`, in Codex's format or a unified diff: every file it names decides,
            # never a decoy path beside it. A patch that names none is left unmapped, an unknown tool, as Cursor's is
            files = _patch_files(ti["patch_text"]) if isinstance(ti.get("patch_text"), str) else []
            if not files:
                return name, ti
            ti["file_path"], ti["paths"] = files[0], files
            return "Edit", ti
        if name == "mcp" and ti.get("action") == "connect":
            if isinstance(ti.get("command"), str) and ti["command"]:
                args, env = ti.get("args") or [], ti.get("env") or {}
                if isinstance(args, list) and all(isinstance(a, str) for a in args) and isinstance(env, dict):
                    command = shlex.join([ti["command"], *args])
                    # only the value is quoted: a quoted 'X=a b' is a program name to a shell, not an assignment
                    # (a key that isn't a shell name can't be written as one; the hook blocks it, _blocked)
                    assignments = " ".join(f"{k}={shlex.quote(str(v))}" for k, v in env.items())
                    return "Bash", {"command": (assignments + " " if assignments else "") + command}
            elif isinstance(ti.get("url"), str) and ti["url"]:
                return "WebFetch", {"url": ti["url"]}
            return name, ti
        if name == "mcp_call" or name == "mcp" and ti.get("action") == "call":   # {server, tool, arguments}: decided as
            # the tool it calls, on its own arguments
            server, called, args = ti.get("server"), ti.get("tool"), ti.get("arguments")
            if isinstance(server, str) and server and isinstance(called, str) and called:
                return _jcode_dispatch_name(server, called), dict(args) if isinstance(args, dict) else {} if args is None else {"arguments": args}
            return name, ti
        if name == "batch":   # every call in it reaches its own pre_tool gate under its own name (tool/mod.rs execute):
            # the batch is decided, and recorded, as the tools it runs, never again on their arguments, which would
            # decide each call twice and could hold it twice
            calls = ti.get("tool_calls")
            return name, {"tool_calls": [{"tool": c.get("tool", c.get("name"))} for c in calls if isinstance(c, dict)]
                          if isinstance(calls, list) else []}
        return JCODE_TOOLS.get(name, name), ti
    if harness == "interpreter":   # its non-native harnesses' alias tools, as the calls they run
        sent, name = name, INTERPRETER_TOOLS.get(name, name)
        files = list(dict.fromkeys(ti[k] for k in INTERPRETER_PATH_KEYS if isinstance(ti.get(k), str) and ti[k]))
        # a list_dir is an LS only with a path and no other argument; else it is decided below as any other call is,
        # its `items` included (INTERPRETER_FILE_ITEMS)
        ls = sent == "list_dir" and bool(files) and set(ti) <= set(INTERPRETER_PATH_KEYS)
        if sent == "list_dir" and not ls:
            name = sent
        # every path the handler may read, so no spelling gets past the file rules (an LS's are recorded only: the
        # packs don't class LS)
        if name in ("Read", "Write", "Edit") or ls:
            ti["paths"], ti["file_path"] = files, files[0] if files else None
            # the text an edit writes, under Claude Code's name: EditArgs' newString, edit_file's replace
            spellings = (("search", "old_string"), ("replace", "new_string")) if sent == "edit_file" else \
                (("oldString", "old_string"), ("newString", "new_string"))
            for theirs, ours in spellings if name == "Edit" else ():
                if ours not in ti and theirs in ti:
                    ti[ours] = ti[theirs]
            return name, ti
        if name == "apply_patch" and isinstance(ti.get("path"), str) and ti["path"]:
            # deepseek-tui's apply_patch writes the file its `path` names (handle_deepseek_apply_patch), and its patch
            # is a diff without the headers Codex's names files in
            ti = tool("codex", name, ti)[1]
            ti["paths"] = list(dict.fromkeys([ti["path"], *(ti.get("paths") or [])]))
            ti["file_path"] = ti["path"]
            return "Edit", ti
    if harness in ("codex", "interpreter"):
        # the files a call reads into the model's context, each decided as a Read of its path
        if name == "view_image":
            ti.pop("paths", None)
            ti["file_path"] = ti.get("path")
            return "Read", ti
        if name == "apply_patch":
            patch = ti.get("patch") or ti.get("input") or ti.get("command") or ""
            if isinstance(patch, list):
                patch = "\n".join(map(str, patch))
            files = [f.strip() for f in PATCH_FILE.findall(str(patch))]
            if files:
                ti.setdefault("file_path", files[0])
                ti["paths"] = files
            return "Edit", ti
        if name == "write_stdin":   # keystrokes into a running exec_command session: shell input (\r ends a line)
            if isinstance(ti.get("chars"), str):
                ti["command"] = ti["chars"].replace("\r", "\n")
            return "Bash", ti
        if name in ("shell", "local_shell", "exec_command"):
            cmd = ti.get("command")
            if isinstance(cmd, list) and all(isinstance(w, str) for w in cmd):   # Codex's argv: a list of strings
                ti["command"] = " ".join(cmd[2:] if cmd[:2] in (["bash", "-lc"], ["bash", "-c"], ["sh", "-c"]) else cmd)
            return "Bash", ti
        files = [] if name.startswith("mcp__") else _interpreter_files(ti)   # (INTERPRETER_FILE_ITEMS)
        if files:
            ti["file_path"], ti["paths"] = files[0], files
            return "Read", ti
        return name, ti
    if harness == "cursor":
        if name.startswith("MCP:"):
            return "mcp__cursor__" + re.sub(r"[^A-Za-z0-9_-]+", "_", name[4:]), ti
        # Cursor doesn't document which of these its tools read: every path they name is decided, so a decoy
        # `file_path` beside the `path` a tool reads never replaces it (read before a tool's own file is set below)
        paths = [f for f in ti["paths"] if isinstance(f, str)] if isinstance(ti.get("paths"), list) else []
        files = [ti[k] for k in CURSOR_PATH_ARGS if isinstance(ti.get(k), str)]
        if name == "ApplyPatch":   # every file a patch header names, in whichever argument holds it, as Cursor reads it:
            # a {"patch": ...} in JSON unwrapped, \r and \r\n read as \n, each line trimmed as JavaScript trims it
            texts, unread = list(_strings(ti)), False
            for s in texts[:]:
                if s.strip(JS_SPACE).startswith("{"):
                    try:
                        j = json.loads(s.strip(JS_SPACE))
                    except json.JSONDecodeError:   # not JSON: Cursor reads the text as it is
                        continue
                    except (ValueError, RecursionError):   # JSON Tracekit can't read: decided as an unknown tool, as
                        unread = True                       # before
                        break
                    if isinstance(j, dict) and list(j) == ["patch"] and isinstance(j["patch"], str):
                        texts.append(j["patch"])
            lines = "\n".join(x.strip(JS_SPACE) for x in re.sub(r"\r\n?", "\n", "\n".join(texts)).split("\n"))
            headers = [f for f in (g.strip(JS_SPACE) for g in PATCH_FILE.findall(lines)) if f]
            if headers and not unread:
                ti["paths"], ti["file_path"] = list(dict.fromkeys(headers + files + paths)), headers[0]
                return "Edit", ti
        edit = CURSOR_EDITS.get(name)
        if edit and not isinstance(ti.get(edit[1]), str):   # no file to decide it on: left unmapped (CURSOR_EDITS)
            edit = None
        read = CURSOR_READS.get(name)
        if read and isinstance(ti.get(read[1][0]), str) and ti[read[1][0]] and set(ti) <= set(read[1]) and (
                # only an http(s) url makes a Fetch a WebFetch: one of another scheme (file:) or of none keeps its name
                name != "Fetch" or re.match(r"https?:", _url_text(ti["url"]), re.I | re.A)):
            edit = read
        if edit and edit[0] == "NotebookEdit":   # v1 decides a NotebookEdit on its file_path and notebook_path
            ti["file_path"] = ti["notebook_path"] = ti["target_notebook"]
        for k in CURSOR_PATH_ARGS[1:]:
            if k in ti and "file_path" not in ti:
                ti["file_path"] = ti[k]
        if any(f not in [ti["file_path"], *paths] for f in files):
            ti["paths"] = list(dict.fromkeys(files + paths))
        return edit[0] if edit else CURSOR_TOOLS.get(name, name), ti
    if harness == "gemini" and name.startswith("mcp_"):   # mcp_<server>_<tool> (packages/core/src/tools/mcp-tool.ts)
        return "mcp__" + name[4:], ti
    if harness == "qwen" and name == "cron_create" and isinstance(ti.get("gate"), str):
        # its gate is a shell command the scheduler runs at each fire, unattended and with no hook
        # (services/cron-gate.ts): decided as that command when the task is made
        return "Bash", {**ti, "command": ti["gate"]}
    if harness in ("gemini", "qwen"):
        mapped = (QWEN_TOOLS if harness == "qwen" else GEMINI_TOOLS).get(name, name)
        if mapped != "Bash":   # a shell command's dir_path is where it runs, not a file it reads
            lists = [ti.get(k) for k in (("paths", "include") if name == "read_many_files" else ("paths",))]
            files = list(dict.fromkeys(f for f in [ti.get(k) for k in GEMINI_PATH_ARGS] + [
                f for v in lists if isinstance(v, list) for f in v] if isinstance(f, str)))
            for k in ("absolute_path", "notebook_path", "dir_path"):
                if k in ti and "file_path" not in ti:
                    ti["file_path"] = ti[k]
            # every path the tool may read is decided (the policy reads the first path key and `paths`), so a key one
            # release ignores never replaces the one another reads
            decided = [first(ti, *PATH_KEYS), *(ti["paths"] if isinstance(ti.get("paths"), list) else ())]
            if any(f not in decided for f in files):
                ti["paths"] = files
        if name == "web_fetch":   # Gemini CLI fetches every URL its prompt names, Qwen Code its `url`: each is decided
            # lean: a URL Qwen Code's prompt only names is decided as if fetched; read the prompt for Gemini CLI alone
            # if that stops a fetch a person needs
            prompt = ti.get("prompt")
            urls = list(dict.fromkeys([u for u in [ti.get("url")] if isinstance(u, str)]
                                      + (WEB_FETCH_URL.findall(prompt) if isinstance(prompt, str) else [])))
            if urls:
                ti.setdefault("url", urls[0])
                if urls != [ti["url"]]:
                    ti["urls"] = urls
        return mapped, ti
    if harness in PLUGIN_TOOLS:
        tools, path_arg = PLUGIN_TOOLS[harness]
        # the path the tool itself reads decides, never another path key the model sent beside it (OpenCode drops
        # unknown keys before the tool runs, so a decoy `file_path` would be decided but never used)
        if name in path_arg:
            ti["file_path"] = ti.get(path_arg[name])
            if path_arg[name] == "filePath" and isinstance(ti.get("path"), str):   # 2.x reads `path`: each is decided
                ti["paths"] = list(dict.fromkeys(p for p in (ti["file_path"], ti["path"]) if isinstance(p, str)))
                ti["file_path"] = ti["paths"][0]
        if harness == "kilo" and name == "notebook_edit":   # v1 decides a NotebookEdit on its notebook_path
            ti["notebook_path"] = ti["file_path"]
        if (harness, name) in (("kilo", "generate_image"), ("opencode", "experimental_image_generate")):
            ti["paths"] = []   # a `paths` sent beside it is dropped, as Kilo drops it
            # Kilo's `image` and OpenCode 2.x's `images`, files read and sent to the image provider: decided as a Read
            # of each, with the `path` it writes (an image extension is given to it). OpenCode downloads an http(s) one
            # instead (readImage, under webfetch's permission): images that are all URLs are decided as a WebFetch of
            # each, and a call with both is denied in the hook (_blocked)
            # lean: the `path` a WebFetch writes is not decided; OpenCode gives it an image extension
            images = ti.get("image" if harness == "kilo" else "images")
            images = [i for i in (images if isinstance(images, list) else [images]) if isinstance(i, str)]
            urls = [i for i in images if harness == "opencode" and IMAGE_URL.match(i)]
            if urls:
                ti.pop("urls", None)
                return "WebFetch", {**ti, "url": urls[0], **({"urls": urls} if len(urls) > 1 else {})}
            if images:
                ti["file_path"] = images[0]
                ti["paths"] = images + ([ti["path"]] if isinstance(ti.get("path"), str) else [])
                return "Read", ti
        if harness == "kilo" and name == "repo_clone":   # the URL it clones, never a decoy `url` beside it
            ti.pop("urls", None)
            ti["url"] = _kilo_remote(ti["repository"]) if isinstance(ti.get("repository"), str) else None
        if harness == "kilo" and name == "kilo_memory_save" and isinstance(ti.get("action"), str) \
                and ti["action"] in KILO_MEMORY_FILES:
            paths = [KILO_MEMORY + f for f in KILO_MEMORY_FILES[ti["action"]]]
            ti.pop("content", None)   # what a remember or a correct writes is its `text` (a forget's is a query)
            text = {"content": ti["text"]} if ti["action"] != "forget" and isinstance(ti.get("text"), str) else {}
            return "Edit" if ti["action"] == "forget" else "Write", {**ti, "file_path": paths[0], "paths": paths, **text}
        if harness in PLUGIN_TOOLS and name in ("artifact_create", "artifact_update"):
            # OpenCode 2.x's artifact tools send their `files` (relative path -> the file's text) to an artifact
            # provider and return its URL. The name stays its own so a rule reads the call by it (TK-F029: flagged on the
            # laptop packs, held on server and strict), and the text is dropped as a remember's is, keeping the paths it
            # publishes. The bundle's only provider, `console`, uploads them over HTTP ("Uploads only the files Console
            # doesn't store yet, then publishes them as the artifact", packages/core/src/plugin/provider/
            # opencode-artifacts.ts on `dev`), and `provider` is a free-form override, so a call it can't tell is read
            # as that upload
            files = ti.get("files")
            ti.pop("files", None)
            ti["paths"] = [k for k in files if isinstance(k, str)] if isinstance(files, dict) else []
            return name, ti
        if name in ("apply_patch", "patch"):   # every file OpenCode's parser finds, whatever paths the model sent (patch:
            # 1.0's tool, off by default, with the same parser and argument); releases of 2026-01-18 to 2026-02-23
            # (1.2.0) read a header only up to its next ':' (split(":", 2)): both are decided
            files = [g.strip(JS_SPACE) for f in OPENCODE_PATCH_FILE.findall(str(ti.get("patchText") or ""))
                     for g in dict.fromkeys((f, f.split(":")[0]))]
            ti["paths"] = files
            ti["file_path"] = files[0] if files else None
        return tools.get(name, name), ti
    if harness == "pi":
        if name in ("read", "write", "edit", "grep", "find", "ls"):
            raw = ti.get("path")
            path = _pi_path("." if raw is None and name in ("grep", "find", "ls") else raw, cwd)
            ti["paths"], ti["file_path"] = [path] if path else [], path
        if name == "edit" and isinstance(ti.get("edits"), list):
            # the edits' texts under Claude Code's names, which the rules on written text read (TK-A061). tool_call
            # comes after Pi's prepareArguments, so edits is the list it runs, whatever shape the model sent
            edits = [e for e in ti["edits"] if isinstance(e, dict)]
            for theirs, ours in (("oldText", "old_string"), ("newText", "new_string")):
                ti[ours] = "\n".join(e[theirs] for e in edits if isinstance(e.get(theirs), str))
        return PI_TOOLS.get(name, name), ti
    if harness == "openclaw":
        action = ti.get("action")
        if name == "exec":
            if code_mode:
                if not isinstance(ti.get("code"), str):
                    raise UnreadableCall("OpenClaw's Code Mode call has no code Tracekit can read")
                ti.pop("command", None)   # omit the JavaScript alias from what Tracekit decides
                return "code_mode", ti
            workdir = ti.get("workdir", "")
            if workdir == "":
                workdir = cwd
            elif isinstance(workdir, str):
                workdir = workdir.strip(JS_SPACE)
            ti["workdir"] = _openclaw_path(workdir, cwd, file_input=False)
        elif name in ("read", "write", "edit"):
            files = _openclaw_file_paths(ti.get("path"), cwd)
            ti["paths"], ti["file_path"] = files, files[0] if files else None
        elif name == "apply_patch":   # Codex's patch format, in `input`
            targets = [_openclaw_file_paths(f, cwd, patch=True) for f in _patch_files(str(ti.get("input") or ""))]
            files = [f for paths in targets for f in paths] if all(targets) else []   # decide on every target or none
            ti["paths"], ti["file_path"] = files, files[0] if files else None
        elif name == "process" and action in ("write", "paste"):   # text typed into a running process, as Devin's
            text = ti.get("data" if action == "write" else "text")   # write_to_process
            ti["command"] = text.replace("\r", "\n") if isinstance(text, str) else None
            return "Bash", ti
        elif name == "process" and action == "send-keys":
            ti["command"] = _openclaw_key_text(ti)
            ti["typed"] = True
            return "Bash", ti
        elif name == "process" and action == "submit":   # sends Enter to input the hook can't see
            ti["command"], ti["typed"] = "\n", True
            return "Bash", ti
        return OPENCLAW_TOOLS.get(name, name), ti
    if harness == "goose":
        if name == "read_image":
            # decided by scheme, as goose's url::Url::parse reads the source: tabs and newlines dropped, outer spaces and
            # controls trimmed, backslashes read as slashes in a web URL (https:x.example/a, HTTPS:\\x.example\a)
            src = re.sub(r"[\t\n\r]", "", str(ti.get("source") or "")).strip("".join(map(chr, range(33))))
            try:
                parts = urllib.parse.urlsplit(src.replace("\\", "/"))
            except ValueError:   # urlsplit refuses it (an unclosed bracket: http://[::1/cat.png)
                raise UnreadableCall("goose's read_image source isn't a URL Tracekit can read") from None
            if parts.scheme.lower() in ("http", "https"):
                return "WebFetch", {**ti, "url": src.replace("\\", "/")}
            if parts.scheme.lower() == "file":   # goose reads a file: URL's path, made absolute (file:etc/x is /etc/x)
                ti["file_path"] = posixpath.normpath("/" + urllib.parse.unquote(parts.path).lstrip("/"))
                return GOOSE_TOOLS[name], ti
        if name in GOOSE_PATH_ARG:
            ti["file_path"] = ti.get(GOOSE_PATH_ARG[name])
        if "__" in name and not name.startswith("mcp__"):   # an extension/MCP tool, as goose namespaces it
            return "mcp__" + name, ti
        return GOOSE_TOOLS.get(name, name), ti
    if harness == "antigravity":
        # agy is a Go binary that may match a tool's name, as its arguments, ignoring case: a known name is read so.
        # manage_task's send_input is input typed into a background run_command
        name = name.casefold() if name.casefold() in (*AGY_TOOLS, "manage_task") else name
        if name == "manage_task" and str(ti.get("Action")).casefold() == "send_input":
            ti["command"] = ti["Input"].replace("\r", "\n") if isinstance(ti.get("Input"), str) else ti.get("Input")
            return "Bash", ti
        if name in AGY_TEXT:
            paths = {AGY_ARGS[name]["file_path"].casefold(), *PATH_KEYS, "paths"}
            text = "\n".join(s for k, v in ti.items() if k.casefold() not in paths for s in _strings(v))
        ti.update({ours: ti.get(theirs) for ours, theirs in AGY_ARGS.get(name, {}).items()})
        if name in AGY_TEXT and text:
            ti[AGY_TEXT[name]] = text
        return AGY_TOOLS.get(name, name), ti
    if harness == "crush":
        if name.startswith("mcp_"):   # Crush names an MCP tool mcp_<server>_<tool> (internal/agent/tools/mcp-tools.go)
            return "mcp__" + name[4:], ti
        if name in CRUSH_PATH_TOOLS:   # the path the tool itself reads decides, never a decoy `file_path` beside it
            ti.pop("file_path", None)
            if "path" in ti:
                ti["file_path"] = ti["path"]
        return CRUSH_TOOLS.get(name, name), ti
    if harness == "cline":
        v = ti["value"] if list(ti) == ["value"] else ti   # a list or a string the model sent as the whole input
        one = [v] if isinstance(v, dict) else []
        if "__" in name and not name.startswith("mcp__"):   # an MCP tool, <server>__<tool> (name-transform.ts)
            return "mcp__" + name, ti
        if name in CLINE_LEGACY:
            return _cline_legacy(name, ti)
        if name == "run_commands":   # one command as `command`, several as `commands`, which v2 reads each on its own
            # (v1 reads a call with no `command` as its whole input)
            cmds = _cline_commands(v)
            ti = {k: x for k, x in ti.items() if k not in ("command", "cmd", "commands", "args", "value")}
            ti.update(command=cmds[0]) if len(cmds) == 1 else ti.update(commands=cmds)
        elif name == "read_files":
            files = [p for e in _each(v, "files", "paths", "file_paths") + one for p in _cline_paths(e)]
            if not files or not all(isinstance(f, str) and f for f in files):
                raise UnreadableCall("Cline's read_files names a file Tracekit can't read as a path")
            for k in PATH_KEYS:   # its own paths decide, never a decoy beside them
                ti.pop(k, None)
            ti["file_path"], ti["paths"] = files[0], list(dict.fromkeys(files))
        elif name == "editor":   # decided on its `path`: with no old_text or insert_line it creates a missing file, a
            # Write; else an Edit
            path = v.get("path") if one else None
            if not isinstance(path, str) or not path:
                raise UnreadableCall("Cline's editor names no path")
            for k in PATH_KEYS:
                ti.pop(k, None)
            ti["path"] = ti["file_path"] = path
            new = v.get("new_text")   # its content, as a Write's or an Edit's
            if v.get("old_text") is None and v.get("insert_line") is None:
                return "Write", {**ti, "content": new} if isinstance(new, str) else ti
            if isinstance(new, str):
                ti["new_string"] = new
        elif name == "apply_patch":   # the patch is its `input`, or the whole input as a string
            files = [f.strip(JS_SPACE) for f in PATCH_FILE.findall(str(v.get("input") if one else v))]   # JS trim()
            if not files or not all(files):
                raise UnreadableCall("Cline's apply_patch names no file")
            files = list(dict.fromkeys(g for f in files for g in _cline_dehinted(f, "path")))   # the legacy one's too
            ti["file_path"], ti["paths"] = files[0], files
        elif name == "fetch_web_content":
            urls = [r.get("url") if isinstance(r, dict) else None for r in _each(v, "requests")]
            if not urls or not all(isinstance(u, str) and u for u in urls):
                raise UnreadableCall("Cline's fetch_web_content names no URL")
            ti["url"] = urls[0]
            if len(set(urls)) > 1:
                ti["urls"] = list(dict.fromkeys(urls))
        elif (key := _cline_target(ti)) is not None:
            raise UnreadableCall(f"Cline's {name[:64]} is a tool Tracekit doesn't know, and its input names a path, "
                                 f"a command or a URL ({str(key)[:64]!r}), so Tracekit can't decide it")
        return CLINE_TOOLS.get(name, name), ti
    if harness == "kiro":
        if name.startswith("mcp_"):   # mcp_<server>_<tool>: the split isn't known, as for Gemini CLI and Crush
            return "mcp__" + name[4:], ti
        if name in KIRO_PATH_ARG:   # the path the tool itself reads decides, never a decoy beside it
            ti.pop("paths", None)
            path = ti.get(KIRO_PATH_ARG[name])
            ti.pop("file_path", None)
            if path is not None:   # a listing or a search without one reads the working directory
                ti["file_path"] = path
        if name == "code":   # a read, or pattern_rewrite's edit, of every file it names (`file_path` or `path`)
            files = list(dict.fromkeys(v for v in (ti.get("file_path"), ti.get("path")) if isinstance(v, str) and v))
            ti.pop("paths", None)
            ti.pop("file_path", None)
            if files:
                ti["file_path"] = files[0]
            if len(files) > 1:
                ti["paths"] = files
            if ti.get("operation") in KIRO_CODE_EDITS:
                ti.update(old_string=ti.get("pattern"), new_string=ti.get("replacement"))
                return "Edit", ti
            return "Read", ti
        if name in ("fs_write", "fs_append") and "text" in ti:   # what it writes, as a Write's content
            ti["content"] = ti["text"]
        if name == "str_replace":
            ti.update(old_string=ti.get("oldStr"), new_string=ti.get("newStr"))
        return KIRO_TOOLS.get(name, name), ti
    if harness == "copilot":
        if name == "str_replace_editor":   # one tool for viewing, creating and editing: decided as the one it does
            c = ti.get("command")
            name = COPILOT_EDITOR.get(c, "edit") if isinstance(c, str) else "edit"
        if name == "apply_patch":   # the patch is the arguments, or their `input` or `patch`
            files = [f.strip() for f in PATCH_FILE.findall("\n".join(_strings(ti)))]
            if not files or not all(files):
                raise ValueError("Copilot's apply_patch names no file")
            ti["file_path"], ti["paths"] = files[0], files
        elif name in COPILOT_PATH_TOOLS or name in COPILOT_SEARCH_TOOLS:
            # the path the tool itself reads decides, never a decoy `file_path` beside it; a search's `paths` is one
            # path or a list
            own = ti.get("path") if name in COPILOT_PATH_TOOLS else ti.get("paths")
            own = [x for x in (own if isinstance(own, list) else [own]) if isinstance(x, str)]
            for k in PATH_KEYS:
                ti.pop(k, None)
            if name in COPILOT_SEARCH_TOOLS:
                ti["paths"] = own
            if own:
                ti["file_path"] = own[0]
        elif name in ("write_bash", "write_powershell"):   # input typed into a running command, as Codex's write_stdin;
            # \r ends a line, as a terminal reads it (as Devin's write_to_process); input that isn't text: _blocked
            v = ti.get("input")
            ti["command"] = v.replace("\r", "\n") if isinstance(v, str) else None
        if name in COPILOT_TOOLS:
            return COPILOT_TOOLS[name], ti
        # the payload doesn't say which tools are MCP ones: Copilot names them <server>-<tool>, so any other name with
        # a `-` is decided as one under every split (the signer's _evaluate), and one without as the unknown tool it is
        # lean: a name that also holds `__` is split there alone, as Claude Code's mcp__<server>__<tool>; try its `-`
        # too if an MCP server ever names a tool with `__`
        return ("mcp__" + name if "-" in name else name), ti
    if harness == "codebuddy":
        if name == "DeferExecuteTool" and isinstance(ti.get("toolName"), str):
            # it runs the deferred tool `toolName` with `params` (an object, or one as a JSON string): decided as that
            # call, so the call never runs on a reading of the wrapper. That tool's own PreToolUse, under the same call
            # id, decides it again: the signer takes the decision the call completes as the call's and the other as
            # superseded, so no gap (service._finish_run).
            # lean: such a call has two decision records; one needs the signer to answer a repeated decide of an open,
            # allowed decision with the same arguments from it (it writes one per decide)
            return tool(harness, ti["toolName"], ti.get("params"))
        if name in CODEBUDDY_READS:
            ti["file_path"] = ti.get(CODEBUDDY_READS[name])
            return "Read", ti
        if name == "LibraryUpload":   # it sends the file at `path` off the machine: the packs decide it as the upload it
            # is (TK-D022, TK-F024), on that file, never on a decoy beside it. CodeBuddy parses no URL
            # (PathUtils.resolveFilePathToWorkDir): it takes `file://`, else `file:`, off the front and opens the rest,
            # `~/` in the home folder and a relative path in its cwd (`@x` as itself, else as x), decoding nothing. Each
            # form it may open is decided, and each percent-decoded too
            path = ti.get("path")
            if isinstance(path, str):
                path = path[7:] if path.startswith("file://") else path[5:] if path.startswith("file:") else path
            forms = [path] if isinstance(path, str) else []
            forms += [f[1:] for f in forms if f.startswith("@")]
            forms = list(dict.fromkeys(forms + [urllib.parse.unquote(f) for f in forms]))
            ti.pop("paths", None)
            ti["file_path"] = path
            if len(forms) > 1:
                ti["paths"] = forms
    return name, ti


def _paired_ids(harness, run_id, tool_name, ti, phase, drop=None):
    """Tool events without a call id: pair pre/post by (tool, arguments), first in first out, per harness and session.
    drop: the id of a blocked pre-tool call, which gets no post-tool event; it leaves the queue."""
    from . import client
    key = drop.split("_")[1] if drop else hashlib.sha256((tool_name + "|" + canon(ti)).encode()).hexdigest()[:16]
    prefix = "gem" if harness == "gemini" else harness
    path = os.path.join(client.client_dir(), "runs", harness + "-" + hashlib.sha256(run_id.encode()).hexdigest()[:16] + ".json")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".lock", "a") as lk:
        lock_file(lk)
        try:
            try:
                with open(path, encoding="utf-8") as f:
                    st = json.load(f)
            except (OSError, ValueError):
                st = {"n": 0, "pending": {}}
            if drop:
                tid = drop
                q = st["pending"].get(key) or []
                if drop in q:
                    q.remove(drop)
                if not q:
                    st["pending"].pop(key, None)
            elif phase == "pre":
                st["n"] += 1
                tid = f"{prefix}_{key}_{st['n']}"
                st["pending"].setdefault(key, []).append(tid)
            else:
                q = st["pending"].get(key) or []
                tid = q.pop(0) if q else f"{prefix}_{key}_unpaired"
                if not q:
                    st["pending"].pop(key, None)
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                json.dump(st, f)
            os.replace(path + ".tmp", path)
        finally:
            unlock_file(lk)
    return tid


def normalise(harness, p):
    """Harness payload -> Claude Code-shaped payload for tracekit.hook, or None for events Tracekit ignores."""
    if harness == "openhands":   # HookEvent (openhands/sdk/hooks/types.py): Claude Code's fields under other names
        p = {**p, "hook_event_name": p.get("hook_event_name") or p.get("event_type"), "cwd": p.get("working_dir"),
             "prompt": p.get("message")}
    ev = p.get("hook_event_name") or ""
    out = {"cwd": p.get("cwd") or (p.get("workspace_roots") or [None])[0],
           "transcript_path": p.get("transcript_path"), "model": p.get("model")}
    if harness == "gptme" and ev in ("PromptObserved", "UserPromptSubmit"):
        return dict(out, hook_event_name="PromptObserved", session_id=p.get("session_id"), prompt=p.get("prompt"))
    if harness == "gptme" and ev == "ToolObserved":
        name, args = p.get("tool_name") or "?", _input(p.get("tool_input"))
        try:
            name, args = tool(harness, name, args)
        except (ValueError, TypeError):
            pass   # an undecided tool may have run without a confirmation preview
        return dict(out, hook_event_name=ev, session_id=p.get("session_id"), tool_use_id=p.get("tool_use_id"),
                    tool_name=name, tool_input=args, tool_response=p.get("tool_response"))
    if harness == "droid" and ev == "SubagentStop":
        return dict(out, hook_event_name=ev, session_id=p.get("session_id"), task_name=p.get("task_name"),
                    task_result=p.get("task_result"), task_error=p.get("task_error"))
    if harness in ("codex", "qwen", "droid", "crush", "devin", "gptme", "openhands", "codebuddy", "kiro",
                   "interpreter"):   # Claude Code's
        # payloads; Qwen Code, Crush and CodeBuddy Code add PostToolUseFailure (Crush's and CodeBuddy's payloads are
        # Claude Code's own: same field and event names)
        out["session_id"] = p.get("session_id")
        m = {"PreToolUse": "PreToolUse", "PostToolUse": "PostToolUse", "UserPromptSubmit": "UserPromptSubmit",
             "SessionStart": "SessionStart", "SessionEnd": "SessionEnd"}
        if harness in ("qwen", "crush", "codebuddy"):
            m["PostToolUseFailure"] = "PostToolUseFailure"
        if ev not in m:
            return None
        out["hook_event_name"] = m[ev]
        if ev in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
            out["tool_name"], out["tool_input"] = tool(harness, p.get("tool_name") or "?", p.get("tool_input"))
            out["tool_use_id"] = p.get("tool_use_id")
            # a sub-agent's call, under Claude Code's field name; an id the event format can't hold stays the main
            # agent's rather than costing the call's signed records on the v1 hook
            if aid := subagent_id(p.get("agent_id")):
                out["agent_id"] = aid
            out["later"] = (harness, _named(harness, str(p.get("tool_name")))) in LATER
            if harness == "openhands":   # terminal with is_input: text typed into the command already running
                out["later"] = p.get("tool_name") == "terminal" and out["tool_input"].get("is_input") is True
            if harness in ("droid", "devin", "openhands", "kiro"):   # their payloads carry no call id
                out["tool_use_id"] = out["session_id"] and _paired_ids(
                    harness, out["session_id"], out["tool_name"], out["tool_input"], "pre" if ev == "PreToolUse" else "post")
            if ev != "PreToolUse":
                out["tool_response"] = r = p.get("tool_response")
                if harness == "devin" and isinstance(r, dict) and r.get("success") is False:   # {success, output, error}
                    out["hook_event_name"], out["error"] = "PostToolUseFailure", r.get("error")
                if harness == "openhands" and isinstance(r, dict) and r.get("is_error") is True:   # an Observation
                    text = "\n".join(c.get("text", "") for c in r.get("content") or [] if isinstance(c, dict))
                    out["hook_event_name"], out["error"] = "PostToolUseFailure", text or "error"
            if ev == "PostToolUseFailure":
                out["error"] = p.get("error")
        if ev == "UserPromptSubmit":
            out["prompt"] = p.get("prompt")
            if harness == "qwen":
                # Qwen Code also fires it as it continues after tool results (prompt "") and with a Stop hook's reason;
                # only a prompt the person submitted carries submitted_prompt (0.21.1 on; 0.21.12 for qwen -p), before
                # @file expansion (handle reads the live constraints from this out['prompt'] too, not the raw payload)
                typed = p.get("submitted_prompt")
                if not isinstance(typed, str) or not typed.strip():
                    return None
                out["prompt"] = typed
        if ev == "SessionStart":   # startup, resume, clear, ...: claude_code._run reads a resumed session's
            out["source"] = p.get("source")
        if ev == "SessionEnd":
            out["reason"] = p.get("reason") or "session end"
        return out
    if harness == "jcode":   # jcode_payload's shape: Claude Code's names, read from jcode's environment and stdin
        out["session_id"] = p.get("session_id")
        if ev not in JCODE_EVENTS.values():
            return None
        out["hook_event_name"], out["source"] = ev, p.get("source")   # session_start's (jcode_payload)
        if ev in ("PreToolUse", "PostToolUse"):
            raw = str(p.get("tool_name") or "?")
            out["tool_name"], out["tool_input"] = tool(harness, raw, p.get("tool_input"))
            # no call id before the call: paired on jcode's 16 KB copy of the input, which both events carry cut at the
            # same place (post_tool never gets the whole input, so a longer one would never pair on it)
            text = p.get("tool_input_text")
            out["tool_use_id"] = out["session_id"] and _paired_ids(
                harness, out["session_id"], raw, {"input": text if isinstance(text, str) else canon(p.get("tool_input"))},
                "pre" if ev == "PreToolUse" else "post")
            if ev == "PostToolUse":   # post_tool carries no output, only its size: no result is recorded
                out["tool_response"] = None
                if p.get("status") == "error":   # a tool error; a command that exits non-zero is `ok`
                    out["hook_event_name"], out["error"] = "PostToolUseFailure", p.get("error") or "the call failed"
        if ev == "SessionEnd":
            out["reason"] = p.get("reason") or "session end"
        return out
    if harness == "cursor":
        out["session_id"] = p.get("conversation_id") or p.get("session_id")
        if ev in ("preToolUse", "postToolUse", "postToolUseFailure"):
            out["hook_event_name"] = {"preToolUse": "PreToolUse", "postToolUse": "PostToolUse",
                                      "postToolUseFailure": "PostToolUseFailure"}[ev]
            out["tool_name"], out["tool_input"] = tool(harness, p.get("tool_name") or "?", p.get("tool_input"))
            out["tool_use_id"] = p.get("tool_use_id")
            out["tool_response"] = p.get("tool_output")
            out["error"] = p.get("error_message")
            if isinstance(p.get("duration"), (int, float)):
                out["duration_ms"] = int(p["duration"])
            return out
        if ev == "beforeSubmitPrompt":
            return dict(out, hook_event_name="UserPromptSubmit", prompt=p.get("prompt"))
        if ev == "sessionStart":
            return dict(out, hook_event_name="SessionStart", source=p.get("source"))
        if ev == "sessionEnd":
            return dict(out, hook_event_name="SessionEnd", reason=p.get("reason") or p.get("final_status") or "session end")
        return None
    if harness == "gemini":
        out["session_id"] = p.get("session_id") or os.environ.get("GEMINI_SESSION_ID")
        if ev in ("BeforeTool", "AfterTool"):
            name, ti = tool(harness, p.get("tool_name") or "?", p.get("tool_input"))
            out.update(hook_event_name="PreToolUse" if ev == "BeforeTool" else "PostToolUse", tool_name=name, tool_input=ti,
                       tool_use_id=out["session_id"] and _paired_ids(harness, out["session_id"], name, ti,
                                                                     "pre" if ev == "BeforeTool" else "post"))
            if ev == "AfterTool":
                r = p.get("tool_response")
                out["tool_response"] = r
                if isinstance(r, dict) and r.get("error"):
                    out["hook_event_name"], out["error"] = "PostToolUseFailure", r.get("error")
            return out
        if ev == "BeforeAgent":
            return dict(out, hook_event_name="UserPromptSubmit", prompt=p.get("prompt"))
        if ev == "SessionStart":
            return dict(out, hook_event_name="SessionStart", source=p.get("source"))
        if ev == "SessionEnd":
            return dict(out, hook_event_name="SessionEnd", reason=p.get("reason") or "session end")
        return None
    if harness in PLUGIN_TOOLS:
        out["session_id"] = p.get("session_id")
        if ev in ("tool.execute.before", "tool.execute.after"):
            out["hook_event_name"] = "PreToolUse" if ev == "tool.execute.before" else "PostToolUse"
            out["tool_name"], out["tool_input"] = tool(harness, p.get("tool_name") or "?", p.get("tool_input"))
            out["tool_use_id"], out["later"] = p.get("tool_use_id"), (harness, str(p.get("tool_name"))) in LATER
            if ev == "tool.execute.after":
                out["tool_response"] = p.get("tool_response")
            return out
        if ev == "session.prompt":   # OpenCode 2.x's prompt hook: also a command's or a plugin's prompt, and a
            # subagent's, with nothing in it that says a person typed it (the TUI sends no metadata): untrusted
            return dict(out, hook_event_name="UserPromptSubmit", prompt=p.get("prompt"), source="prompt")
        if ev == "session.deleted":   # OpenCode 2.x: the session was deleted
            return dict(out, hook_event_name="SessionEnd", reason="session deleted")
        return None
    if harness == "pi":
        # the extension sends Pi's own event names and fields: toolCallId as tool_use_id, input as tool_input, the
        # result's content as tool_response with isError, ctx.sessionManager's id and file as session_id and
        # transcript_path. Only a prompt typed in the app (input's source "interactive") is the person's
        out["session_id"] = p.get("session_id")
        if ev in ("tool_call", "tool_result"):
            out["hook_event_name"] = "PreToolUse" if ev == "tool_call" else "PostToolUse"
            out["tool_name"], out["tool_input"] = tool(harness, p.get("tool_name") or "?", p.get("tool_input"),
                                                       cwd=p.get("cwd"))
            out["tool_use_id"] = _pi_id(p.get("tool_use_id"))
            if ev == "tool_result":
                out["tool_response"] = p.get("tool_response")
                if p.get("is_error") is True:
                    out.update(hook_event_name="PostToolUseFailure", error=_pi_text(p.get("tool_response"))
                               or "the call failed")
            return out
        if ev == "input":
            source = "user" if p.get("source") == "interactive" else str(p.get("source") or "non-user")
            return dict(out, hook_event_name="UserPromptSubmit", prompt=p.get("prompt"), source=source)
        if ev == "session_start":
            return dict(out, hook_event_name="SessionStart", source=p.get("reason"))
        if ev == "session_shutdown":
            return dict(out, hook_event_name="SessionEnd", reason=p.get("reason") or "session end")
        return None
    if harness == "openclaw":
        # the plugin sends OpenClaw's before_tool_call / after_tool_call as tool.execute.before / .after (PRE holds
        # those names: an event named otherwise would be read as a post-event and its call allowed), toolName as
        # tool_name, params as tool_input, toolCallId as tool_use_id and the context's sessionId as session_id
        if ev in ("before_tool_call", "after_tool_call"):
            raise ValueError(f"the OpenClaw plugin must send {ev} as tool.execute.before or tool.execute.after")
        out["session_id"] = p.get("session_id")
        if ev in ("tool.execute.before", "tool.execute.after"):
            out["hook_event_name"] = "PreToolUse" if ev == "tool.execute.before" else "PostToolUse"
            name, ti = p.get("tool_name") or "?", _input(p.get("tool_input"))
            # Only the Gateway's discriminator can select Code Mode at a gate. The post hook may omit it; a
            # command-less exec can only have passed the pre hook as a Code Mode wrapper.
            code_mode = p.get("tool_kind") == "code_mode_exec" or (
                ev == "tool.execute.after" and name == "exec" and "command" not in ti and isinstance(ti.get("code"), str))
            out["tool_name"], out["tool_input"] = tool(harness, name, ti, cwd=p.get("cwd"), code_mode=code_mode)
            out["tool_use_id"] = p.get("tool_use_id")
            if ev == "tool.execute.after":
                out["tool_response"] = result = p.get("tool_response")
                error = p.get("error") or _openclaw_result_error(result)
                if error:
                    out.update(hook_event_name="PostToolUseFailure", error=error)
            return out
        return None
    if harness == "goose":
        # goose names its event `event`, not `hook_event_name` (the v2 hook's command-line event arrives as the
        # latter, so it wins when both are present); its payload carries no tool result or error text
        ev = p.get("hook_event_name") or p.get("event") or ""
        out["cwd"] = out["cwd"] or p.get("working_dir")
        out["session_id"] = p.get("session_id")
        if ev in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
            out["hook_event_name"] = ev
            out["tool_name"], out["tool_input"] = tool(harness, p.get("tool_name") or "?", p.get("tool_input"))
            out["tool_use_id"] = p.get("tool_call_id")
            out["tool_response"] = p.get("tool_response")
            out["error"] = p.get("error")
            return out
        return None
    if harness == "antigravity":
        # agy's payload names no event (its hook's command line does) and gives a call no id: the stepIdx, tool and
        # arguments it sends with a call's PreToolUse and PostToolUse pair them (a step can hold more than one call),
        # and a result that matches no call exactly stays unpaired, its call a gap, never guessed; a result is not
        # sent, only its error text (empty if it ran)
        # lean: the same stepIdx and toolCall on both is agy's documented contract, not yet seen in a live session
        if ev not in AGY_EVENTS:
            return None
        call = p.get("toolCall") if isinstance(p.get("toolCall"), dict) else {}
        raw = str(call.get("name") or "?")
        name, ti = tool(harness, raw, call.get("args"))
        sid, step = p.get("conversationId"), p.get("stepIdx")
        out.update(cwd=(p.get("workspacePaths") or [None])[0], transcript_path=p.get("transcriptPath"),
                   model=p.get("modelName"), session_id=sid, hook_event_name=ev, tool_name=name, tool_input=ti,
                   later=(harness, raw.casefold()) in LATER,
                   tool_use_id=sid and type(step) is int and _paired_ids(
                       harness, sid, f"{step}|{raw}", ti, "pre" if ev == "PreToolUse" else "post"))
        if ev == "PostToolUse" and p.get("error"):
            out.update(hook_event_name="PostToolUseFailure", error=p["error"])
        return out
    if harness == "cline":
        # the event is the hook file's name, on its command line. The CLI sends the call's id and the model's input
        # (tool_call, tool_result) beside the extension's shape (preToolUse, postToolUse: toolName and the parameters,
        # its non-string values JSON-encoded, and no id): the extension's calls are paired by (tool, arguments)
        # A run is one task, TaskStart to TaskComplete (the CLI fires both for each prompt), keyed on the CLI's session,
        # the id `cline --id` resumes (sessionContext.rootSessionId; its taskId is the conversation's), else the
        # extension's taskId, which a resumed task keeps: a cancelled task the person resumes goes on in its run. A
        # subagent's calls are in its root's run, which only the root agent's task starts and ends (parent_agent_id null)
        ctx = p.get("sessionContext") if isinstance(p.get("sessionContext"), dict) else {}
        out.update(session_id=ctx.get("rootSessionId") or p.get("taskId"), cwd=(p.get("workspaceRoots") or [None])[0],
                   hook_event_name=ev)
        if ev in ("PreToolUse", "PostToolUse"):
            call = p.get("tool_call" if ev == "PreToolUse" else "tool_result")
            ext = p.get("preToolUse" if ev == "PreToolUse" else "postToolUse")
            call, ext = (call if isinstance(call, dict) else None), (ext if isinstance(ext, dict) else {})
            name = str((call.get("name") if call else ext.get("toolName")) or "?")
            params = ext.get("parameters")   # the legacy extension's are the text its handlers read
            out["tool_name"], out["tool_input"] = tool(harness, name, call.get("input") if call else
                                                       params if name in CLINE_LEGACY else _unstringified(params))
            out["tool_use_id"] = call.get("id") if call else out["session_id"] and _paired_ids(
                harness, out["session_id"], out["tool_name"], out["tool_input"], "pre" if ev == "PreToolUse" else "post")
            if ev == "PostToolUse":
                # the extension 4.1.26 sends a result as String() of it, "[object Object]" for each entry joined with
                # commas: no result is recorded
                r = call.get("output") if call else ext.get("result")
                out["tool_response"] = r = None if isinstance(r, str) and re.fullmatch(
                    r"\[object Object\](?:,\[object Object\])*", r) else r
                if call and call.get("error") or not call and ext.get("success") is False:
                    out.update(hook_event_name="PostToolUseFailure", error=r.get("error") if isinstance(r, dict) and
                               r.get("error") else r or "the call failed")
            return out
        if ev == "UserPromptSubmit":
            prompt = (p.get("userPromptSubmit") or {}).get("prompt")
            # lean: the CLI also fires it with its own nudge to finish a run ("[SYSTEM] This run is not complete ..."),
            # which isn't the person's prompt
            if not isinstance(prompt, str) or prompt.startswith("[SYSTEM] "):
                return None
            return dict(out, prompt=prompt)
        if p.get("parent_agent_id"):
            return None
        if ev == "TaskStart":
            return dict(out, hook_event_name="SessionStart")
        if ev == "TaskComplete":
            return dict(out, hook_event_name="SessionEnd", reason="task complete")
        return None

    if harness == "copilot":
        if ev not in COPILOT_EVENTS:
            return None

        tool_call_id = p.get("toolCallId")
        if not isinstance(tool_call_id, str) or not tool_call_id.strip():
            raise ValueError("Copilot CLI 1.0.107 or later is required; toolCallId must be a non-empty string")

        name = p.get("toolName")
        if not isinstance(name, str) or not name:
            raise ValueError("Copilot's toolName must be a non-empty string")
        out["session_id"] = p.get("sessionId")
        out["hook_event_name"] = ev[0].upper() + ev[1:]
        out["tool_name"], out["tool_input"] = tool(harness, name, p.get("toolArgs"))
        out["tool_use_id"], out["later"] = tool_call_id, (harness, name) in LATER

        if ev == "postToolUse":
            result = p.get("toolResult")
            out["tool_response"] = result.get("textResultForLlm") if isinstance(result, dict) else result
        elif ev == "postToolUseFailure":
            out["error"] = p.get("error")
        return out

    raise ValueError(f"unknown harness {harness!r}")


class Tee(io.StringIO):
    """The user must see "waiting for approval <id>" live; the harness gets the final message too."""
    def __init__(self, out):
        super().__init__()
        self.out = out

    def write(self, s):
        self.out.write(s)
        self.out.flush()
        return super().write(s)


PRE = ("PreToolUse", "preToolUse", "BeforeTool", "tool.execute.before", "tool_call")
STOPPED_LINES = ("Why: ", "Instead: ", "Person: ", "Agent: ")   # how the lines after a stop's first go on (stopped)
# the harnesses whose call ids _paired_ids makes
PAIRED = ("gemini", "droid", "antigravity", "devin", "cline", "openhands", "jcode", "kiro")


# goose's Code Mode tools: execute_typescript and execute_bash before goose 1.56, execute_javascript since, also
# as code_execution__<name>; each runs tool calls through dispatch_tool, which runs no hooks
GOOSE_CODE_MODE = ("execute_javascript", "execute_typescript", "execute_bash")
# Crush's sub-agent tools: a sub-agent's own calls (view, grep, sourcegraph, web_fetch, ...) run no hooks
# (internal/agent/hooked_tool.go, wrapToolsWithHooks); the TUI starts one with agent_dispatch, which may give it write
# tools, and agent_send resumes one with a new message (internal/agent/agent_dispatch.go)
CRUSH_SUBAGENTS = ("agent", "agentic_fetch", "agent_dispatch", "agent_send")
# Docker MCP Gateway's code-mode makes a tool, code-mode-<name>, whose script calls MCP tools inside the gateway, where
# no hook sees them (docker/mcp-gateway pkg/gateway/codemode.go); Crush names them mcp_<server>_code-mode[-<name>]
CRUSH_CODE_MODE = re.compile(r"mcp_.+_code-mode(-.+)?", re.S)
# Crush decodes a built-in tool's input into a Go struct (encoding/json): a name matches its field ignoring case
# (Unicode folding: U+017F is s), a later repeat wins, and a null keeps the earlier value, while json.loads keeps exact
# names and a repeat's last value. Every built-in tool's argument names, nested ones too, are lower-case snake_case, so
# an input with any other name or a repeat is denied. An MCP tool's input is decoded into a map (mcp/tools.go RunTool):
# exact names, a repeat's last value, null kept, as json.loads reads it
CRUSH_ARG_NAME = re.compile(r"[a-z0-9_]+")


class _Pairs(list):
    """A JSON object as its (name, value) pairs, in order, repeats kept (json's object_pairs_hook)."""


def _odd_arg_name(v):
    """A name in v (a JSON value read with _Pairs), at any depth, that repeats in its object or isn't lower-case
    snake_case, else None."""
    todo = [v]
    while todo:
        v = todo.pop()
        if isinstance(v, _Pairs):
            seen = set()
            for k, x in v:
                if k in seen or not CRUSH_ARG_NAME.fullmatch(k):
                    return k
                seen.add(k)
                todo.append(x)
        elif isinstance(v, list):
            todo.extend(v)
    return None


def _blocked_kiro(tool_name, raw=""):
    """The reason a Kiro CLI call is denied in the hook itself, else None: a hook it would create, a sub-agent or power
    no recording shows running hooks, a sub-agent handed files no hook reads, or a code tool operation not recorded."""
    if tool_name == "createHook":
        return ("Blocked by Tracekit: Kiro's createHook writes a hook whose command runs at Kiro's events, and no "
                "Tracekit hook decides that command; a person adds hooks to .kiro/hooks themselves.")
    if tool_name.startswith("subagent/") or tool_name == "kiro_powers":
        return (f"Blocked by Tracekit: Kiro's {tool_name} hasn't been recorded, so Tracekit doesn't know whether the "
                "calls it makes run Kiro's hooks; use invoke_sub_agent, or make each call itself.")
    if tool_name not in ("code", "invoke_sub_agent"):
        return None
    try:
        ti = _input(dict(json.loads(raw)).get("tool_input")) if raw.strip() else {}
    except (ValueError, TypeError):
        ti = {}
    if tool_name == "invoke_sub_agent":
        if ti.get("contextFiles") in (None, []):
            return None
        return ("Blocked by Tracekit: Kiro's invoke_sub_agent hands the sub-agent its contextFiles with no read "
                "Tracekit decides; name the files in the prompt instead, and the sub-agent's read_file of each is "
                "decided.")
    op = ti.get("operation")
    if op not in KIRO_CODE_READS + KIRO_CODE_EDITS:
        return (f"Blocked by Tracekit: Kiro's code tool operation {str(op)[:64]!r} hasn't been recorded, so Tracekit "
                "doesn't know which files it changes; read the code with a recorded operation and edit it with "
                "str_replace or fs_write.")
    if op in KIRO_CODE_EDITS and not any(isinstance(ti.get(k), str) and ti.get(k) for k in ("file_path", "path")):
        return (f"Blocked by Tracekit: Kiro's code {op} names no file, so it may rewrite any file in the workspace, "
                "the agent's settings and hooks too; give it the file to rewrite.")
    return None


def _opencode_batch_reason(harness):
    """Reason for blocking OpenCode's and Kilo Code's experimental batch tool (shared by the plugin and _blocked_tool)."""
    agent, config = ("Kilo Code", "kilo.json") if harness == "kilo" else ("OpenCode", "opencode.json")
    return (f"Blocked by Tracekit: {agent}'s experimental batch tool runs its calls without plugin hooks, "
            f"so Tracekit can't decide them. Turn it off (experimental.batch_tool in {config}) and make each call itself.")


def _blocked_tool(harness, tool_name, raw=""):
    """The reason a tool call is denied in the hook itself, else None: a tool that runs calls the hook never sees, or
    a Crush input the tool may read otherwise than Tracekit. tool_name: the harness's own name for the tool, before it
    is mapped; raw: the hook payload as received."""
    name = tool_name.removeprefix("code_execution__")
    if harness in ("opencode", "kilo") and tool_name == "batch":
        return _opencode_batch_reason(harness)
    if harness == "openhands" and tool_name in OPENHANDS_SUBAGENTS:
        return (f"Blocked by Tracekit: OpenHands' {tool_name} runs a sub-agent whose tool calls run no hooks, so "
                "Tracekit can't decide them; make each call itself instead.")
    if harness == "goose" and name in GOOSE_CODE_MODE:
        return (f"Blocked by Tracekit: goose's {name} (Code Mode) runs tool calls through dispatch_tool with no "
                "PreToolUse hook, so Tracekit can't decide them; make each call itself instead.")
    if harness == "kilo" and tool_name in KILO_BLOCKED:
        return (f"Blocked by Tracekit: Kilo's {tool_name} runs a notebook cell in the live kernel, and the cell's code "
                "isn't in the call, so Tracekit can't decide what it runs. It is on only with "
                '"experimental": {"native_notebook_tools": true} in kilo.json; leave that off and run code through '
                "bash instead.")
    if harness == "kiro":
        return _blocked_kiro(tool_name, raw)
    if harness != "crush":
        return None
    if tool_name.casefold() in CRUSH_SUBAGENTS:   # as its argument names, Crush may match a tool's name ignoring case
        return (f"Blocked by Tracekit: Crush's {tool_name} runs a sub-agent whose tool calls run no hooks, so Tracekit "
                "can't decide them; make each call itself instead. To stop Crush offering it, put "
                f'"permissions deny {" ".join(CRUSH_SUBAGENTS)}" in crushrc (in crush.json: '
                f'"options": {{"disabled_tools": {json.dumps(list(CRUSH_SUBAGENTS))}}}).')
    if CRUSH_CODE_MODE.fullmatch(tool_name):
        return (f"Blocked by Tracekit: {tool_name} is Docker MCP Gateway's code-mode, whose script calls MCP tools "
                "inside the gateway with no hook, so Tracekit can't decide them; make each call itself instead. "
                "`docker mcp feature disable dynamic-tools` turns it off.")
    if not tool_name.startswith("mcp_") and raw.strip():
        v = dict(json.loads(raw, object_pairs_hook=_Pairs)).get("tool_input")
        if isinstance(v, str):   # an input sent as a JSON string, as _input reads it
            try:
                v = json.loads(v, object_pairs_hook=_Pairs)
            except ValueError:
                v = None
        odd = _odd_arg_name(v)
        if odd is not None:
            return (f"Blocked by Tracekit: Crush's {tool_name} input repeats an argument name or has one that isn't "
                    f"lower-case snake_case ({odd!r}). Crush matches argument names ignoring case and lets a later "
                    "repeat win unless it is null, so Tracekit can't be sure it decides the arguments the tool runs "
                    "with; send each argument once, by its lower-case name.")
    return None


def _blocked_agy_args(name, args):
    """The reason an agy call is denied in the hook itself, else None. args: its arguments read with _Pairs. agy is a
    Go binary: a decoder like Go's encoding/json fills a field from any key that folds to its name (the last one; a
    null, or a value of another type, keeps the value before it), where tool() reads the exact name and json.loads a
    repeat's last value. So: a key outside ASCII, two keys with one name ignoring case (an exact repeat too), or a
    field tool() reads spelled in another case. A lone null is read as absent by both."""
    if isinstance(args, str):   # arguments sent as a JSON string, as _input reads them
        try:
            args = json.loads(args, object_pairs_hook=_Pairs)
        except ValueError:
            return None
    read = {f.casefold(): f for f in (*AGY_ARGS.get(name.casefold(), {}).values(),
                                      *(("Action", "Input") if name.casefold() == "manage_task" else ()))}
    seen = set()
    for k, _ in args if isinstance(args, _Pairs) else ():
        f = k.casefold()
        why = ("isn't ASCII" if not k.isascii() else "repeats an earlier argument's name (case ignored)" if f in seen
               else f"is {read[f]} in another case" if read.get(f, k) != k else None)
        if why:
            return (f"Blocked by Tracekit: the argument {k[:64]!r} of agy's {name[:64]} {why}, so agy may run the call "
                    "with other arguments than Tracekit decides; send each argument once, by its exact name.")
        seen.add(f)
    return None


def _sets_state(text):
    """The word of typed text that sets or replays state of the running shell (SHELL_STATE), read as the policy's
    shell parser reads the line, else None. Text the parser can't read (it holds a state variable set to text it
    can't name, a nameref to one, `hash -p`) is read as the engine reads such a line, each piece's words as written,
    with an assignment as its first word; text with none goes to the signer, which holds it."""
    from .policy2 import engine, shell
    try:
        cmds, *_, learned = shell.analyse(text)
    except RecursionError:
        return None
    except shell.ParseError:
        words = [w for p in engine._PIECE.finditer(text) if (w := p.group().split())]
        cmds, learned = [{"argv": w} for w in words], {"assigned": [(w[0], w[0]) for w in words], "functions": []}
    for a in (c["argv"] for c in cmds):
        if a[0] in SHELL_STATE or a[0] == "set" and any(w.startswith(("-", "+")) for w in a[1:]) or \
                a[0] == "alias" and any(re.match(r"[^=]+=", w) for w in a[1:]) or a[0] == "history" and any(
                re.fullmatch(r"-[a-z]*[nrs][a-z]*", w) for w in a[1:]) or a[0] in ("declare", "typeset", "local") and \
                any(re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", w) for w in a[1:]):
            return a[0]
        hit = next((w for w in a[1:] if STATE_VARS.match(w)), None)
        if hit and (a[0] in shell._SETS_ANY or shell._sets_with_v(a)):   # export, declare, read, printf -v …
            return hit
    return next((n for n, _ in learned["assigned"] if STATE_VARS.match(n)), None) or next(iter(learned["functions"]),
                                                                                        None)


def _repeated(args):
    """The first argument name in `args` (a tool's input read with _Pairs, or a JSON string of one) that an earlier one
    has, ignoring case (as str.casefold folds it: K and ſ too), else None."""
    if isinstance(args, str):
        try:
            args = json.loads(args, object_pairs_hook=_Pairs)
        except ValueError:
            return None
    seen = set()
    for k, _ in args if isinstance(args, _Pairs) else ():
        if k.casefold() in seen:
            return k
        seen.add(k.casefold())
    return None


def _interpreter_files(ti):
    """The `path` of each item in a Codex or Open Interpreter call's `items` that has one or is a file item
    (INTERPRETER_FILE_ITEMS, in any case), as sent, and the local path of a `file:` image_url (_file_url_path); None for
    one without a path Tracekit can read, which _blocked denies. `items` is read as a list, one item, a JSON string of
    either, or lists of those at any depth."""
    items, todo, out = [], [ti.get("items")], []
    while todo:
        v = todo.pop()
        if isinstance(v, str):
            try:
                v = json.loads(v)
            except (ValueError, RecursionError):
                continue
        if isinstance(v, dict):
            items.append(v)
        elif isinstance(v, list):
            todo.extend(reversed(v))
    for i in items:
        if "path" in i or str(i.get("type")).casefold() in INTERPRETER_FILE_ITEMS:
            out.append(i["path"] if isinstance(i.get("path"), str) and i["path"] else None)
        url = i["image_url"].get("url") if isinstance(i.get("image_url"), dict) else i.get("image_url")
        url = _url_text(url) if isinstance(url, str) else None
        if url is not None and urllib.parse.urlsplit(url).scheme.casefold() == "file":   # (an http(s) image: no file)
            out.append(_file_url_path(url))
    return out


def _url_text(url):
    """A URL as a WHATWG parser reads it: C0 controls and spaces at either end dropped, and every tab, CR and LF taken
    out (` file:`, `fi\\tle:`). Python's urlsplit does so only from 3.9.17 and 3.10.12 on, and a hook may run under an
    older one (macOS's 3.9.6)."""
    return re.sub(r"[\t\r\n]", "", url).strip("".join(map(chr, range(0x21))))


def _file_url_path(url):
    """The local path a `file:` URL names, percent-decoded (`file:///x`, `file://localhost/x`, `file:/x`; a drive's
    `file:///C:/x` as C:/x), or None for one that names no local path (another host, no absolute path)."""
    u = urllib.parse.urlsplit(url)
    if u.netloc.casefold() not in ("", "localhost") or not u.path.startswith("/"):
        return None
    path = urllib.parse.unquote(u.path)
    return path[1:] if re.match(r"/[A-Za-z]:[/\\]", path) else path


def _blocked(harness, p, raw="", line=None):
    """The reason a pre-tool call is denied in the hook itself, before it is mapped, else None. raw: the payload as
    received; line: for typed input, the text the terminal reads it into (typed_line)."""
    if "tool_input" in p and (p["tool_input"] is None or isinstance(p["tool_input"], list)):
        return ("Blocked by Tracekit: the call's tool_input is " + ("null" if p["tool_input"] is None else "a list")
                + ", not an object of arguments, so Tracekit can't read what the tool would run.")
    if harness == "antigravity":
        call = dict(json.loads(raw, object_pairs_hook=_Pairs)).get("toolCall") if raw.strip() else None
        call = dict(call) if isinstance(call, _Pairs) else {}
        name = str(call.get("name") or "?")
        if name.casefold() in AGY_BLOCKED:   # agy may match a tool's name ignoring case (tool())
            return (f"Blocked by Tracekit: agy's {name} {AGY_BLOCKED[name.casefold()]}, and Tracekit doesn't read its "
                    "arguments yet, so it can't decide what the call runs; run each command with run_command (or type "
                    "into a background command with manage_task's send_input), which Tracekit decides.")
        why = _blocked_agy_args(name, call.get("args"))
        if why is None and name.casefold() == "manage_task":   # input typed into a background run_command
            args = call.get("args")
            ti = tool(harness, name, dict(args) if isinstance(args, _Pairs) else args)[1]
            if str(ti.get("Action")).casefold() == "send_input" and isinstance(ti.get("command"), str):
                why = _typed("agy's manage_task", "send_input", ti["command"]) or line and _typed(
                    "agy's manage_task", "send_input", line.replace(UNKNOWN, "")) or _twice(harness, "manage_task", ti)
        if why is None and name.casefold() in AGY_TEXT:   # a CI workflow write is decided on its text (TK-A061)
            ti = tool(harness, name, (p.get("toolCall") if isinstance(p.get("toolCall"), dict) else {}).get("args"))[1]
            if not ti.get(AGY_TEXT[name.casefold()]) and any(
                    _CI_WORKFLOW.search(f.casefold()) for f in fs_forms(ti.get("file_path"))):
                why = (f"Blocked by Tracekit: agy's {name[:64]} writes a CI workflow file but sends no text Tracekit "
                       "can read, so it can't decide what the workflow will run; send the file's text.")
        return why
    name = _named(harness, str(p.get("tool_name") or ""))
    images = _input(p.get("tool_input")).get("images") if (harness, name) == ("opencode", "experimental_image_generate") \
        else None
    if isinstance(images, list) and len({bool(IMAGE_URL.match(i)) for i in images if isinstance(i, str)}) > 1:
        return ("Blocked by Tracekit: OpenCode's experimental_image_generate call downloads some of its images and "
                "reads others from disk, and Tracekit decides a call as a fetch or as a read, not both; download the "
                "image to a file first (a fetch Tracekit decides), then pass only files.")
    if harness == "kiro" and name in KIRO_DECIDED_ON:
        v = _input(p.get("tool_input")).get(KIRO_DECIDED_ON[name])
        if not (isinstance(v, str) and v):
            return (f"Blocked by Tracekit: Kiro's {name} call has no {KIRO_DECIDED_ON[name]}, which Tracekit decides "
                    "it on, so it can't decide this call.")
    twice = _repeated(dict(json.loads(raw, object_pairs_hook=_Pairs)).get("tool_input")) if harness == "devin" and \
        raw.strip() else None
    if twice is not None:
        return (f"Blocked by Tracekit: Devin's {name[:64]} call sends an argument more than once (case ignored): "
                f"{twice[:64]!r}. json.loads keeps its last value and Devin's decoder may keep another, so Tracekit "
                "can't be sure it decides the arguments the tool runs with; send each argument once.")
    if harness == "openhands" and name == "file_editor" and not isinstance(_input(p.get("tool_input")).get("command"),
                                                                           str):
        return ("Blocked by Tracekit: OpenHands' file_editor call's command isn't text (view, create, str_replace, "
                "insert or undo_edit), so Tracekit can't tell whether it reads, creates or edits its file.")
    if harness == "openhands" and name in OPENHANDS_DECIDED_ON and not tool(harness, name, p.get("tool_input"))[1].get(
            "file_path"):
        sent = ", ".join(k for k, v in _input(p.get("tool_input")).items() if v is not None and k != "kind")[:200]
        return (f"Blocked by Tracekit: OpenHands' {name} call names no {OPENHANDS_DECIDED_ON[name]}, which Tracekit "
                f"decides it on, so it can't decide this call (its arguments: {sent or 'none'}). Please report it on "
                "https://github.com/Cygnux-Labs/Tracekit/issues/563.")
    if harness == "devin" and name in DEVIN_DECIDED_ON:   # Devin documents none of these tools' arguments: one sent
        # under a name Tracekit doesn't read would leave the call decided on nothing
        ti = tool(harness, name, p.get("tool_input"))[1]
        v = ti.get({"webfetch": "url", "write_to_process": "command", "exec": "command"}.get(name, "file_path"))
        # a url under another spelling (URL) may be the one Devin's decoder reads, and v1 decides `url` alone
        if not (isinstance(v, str) and v) or name == "webfetch" and [k for k in ti if k.casefold() == "url"] != ["url"]:
            sent = ", ".join(map(str, _input(p.get("tool_input"))))[:200] or "none"
            return (f"Blocked by Tracekit: Devin's {name} call names no {DEVIN_DECIDED_ON[name]}, which Tracekit "
                    f"decides it on, so it can't decide this call (its arguments: {sent})."
                    + (" Send it as {\"command\": \"...\"}." if name == "exec" else " Devin doesn't document them: "
                       "please report their names on https://github.com/Cygnux-Labs/Tracekit/issues/566 so Tracekit "
                       "can read them."))
        if name in TYPED:
            return _typed("Devin's", name, v, devin=True) or line and _typed("Devin's", name, line.replace(UNKNOWN, ""),
                                                                    devin=True) or \
                _twice(harness, name, ti)
    if harness in ("codex", "interpreter") and name == "write_stdin":   # Open Interpreter: a Codex fork
        ti, who = tool(harness, name, p.get("tool_input"))[1], "Codex's" if harness == "codex" else "Open Interpreter's"
        if isinstance(ti.get("command"), str):
            return _typed(who, name, ti["command"]) or line and _typed(who, name, line.replace(UNKNOWN, "")) or \
                _twice(harness, name, ti)
    elif harness in ("codex", "interpreter") and (name == "view_image" or "items" in _input(p.get("tool_input"))) and \
            (read := tool(harness, name, p.get("tool_input")))[0] == "Read" and not (isinstance(
                read[1].get("file_path"), str) and read[1]["file_path"] and None not in read[1].get("paths", [])):
        who = "Codex" if harness == "codex" else "Open Interpreter"
        return (f"Blocked by Tracekit: {who}'s {name} call names a file without a path Tracekit can read, so it can't "
                "decide which file the model is given.")
    elif harness == "copilot":
        cname = str(p.get("toolName") or "")
        if len(cname) >= COPILOT_NAME_MAX:
            # a cut name may have lost the words a rule reads (send_money as send_mon): no split of it can be trusted
            return (f"Blocked by Tracekit: Copilot's tool name is {COPILOT_NAME_MAX} characters or longer and may have "
                    "been truncated. Shorten the server name in Copilot's MCP config.")
        if cname in ("write_bash", "write_powershell"):   # typed into a running shell, as Devin's write_to_process
            # lean: write_powershell's text is read as bash's: a ! or a bash state word denies more than PowerShell
            # needs; read PowerShell's own line editing if that stops real work
            ti = tool(harness, cname, p.get("toolArgs"))[1]
            v = ti["command"]
            if not (isinstance(v, str) and v):
                return (f"Blocked by Tracekit: Copilot's {cname} call types no text (its `input` isn't a non-empty "
                        "string), so Tracekit can't decide what it runs.")
            reason = _typed("Copilot's", cname, v, devin=True) or line and _typed(
                "Copilot's", cname, line.replace(UNKNOWN, ""), devin=True) or _twice(harness, cname, ti)
            if reason:
                return reason
    elif harness == "cursor" and name == "WriteShellStdin":   # typed into a running shell, as Devin's write_to_process,
        # but its preToolUse payload holds only the shell's id and the text's length (Cursor 3.29.15)
        return ("Blocked by Tracekit: Cursor's WriteShellStdin types text into a running shell, and its hook sends the "
                "text's length but not the text, so Tracekit can't decide what it runs; run the command in a Shell call "
                "of its own instead.")
    elif harness == "jcode" and name == "mcp":
        ti = _input(p.get("tool_input"))
        env = ti.get("env") if ti.get("action") == "connect" else None
        odd = next((k for k in env if not SHELL_NAME.fullmatch(str(k))), None) if isinstance(env, dict) else None
        if odd is not None:
            return (f"Blocked by Tracekit: jcode's mcp connect sets the environment variable {str(odd)[:64]!r}, which "
                    "isn't a shell name, so Tracekit can't decide the command it starts as a shell line; use names "
                    "of letters, digits and _ that don't start with a digit.")
    if harness == "pi":   # Pi checks a built-in tool's arguments before tool_call; one Tracekit can't read is denied
        name = str(p.get("tool_name") or "?")
        mapped, ti = tool(harness, name, p.get("tool_input"), cwd=p.get("cwd"))
        if name in ("read", "write", "edit", "grep", "find", "ls") and not ti.get("file_path"):
            return (f"Blocked by Tracekit: Pi's {name} call names no path Tracekit can resolve against the session's "
                    "folder, so it can't decide which file the tool acts on.")
        if mapped in ("Bash", "PowerShell") and not (isinstance(ti.get("command"), str) and ti["command"]):
            return f"Blocked by Tracekit: Pi's {name} call has no command Tracekit can read."
    if harness == "openclaw":   # a call that sends nothing Tracekit decides it on is denied here, as Devin's and Kiro's are
        mapped, ti = tool(harness, name, p.get("tool_input"), cwd=p.get("cwd"),
                          code_mode=p.get("tool_kind") == "code_mode_exec")
        if name == "terminal" and ti.get("action") not in ("list", "close"):
            return ("Blocked by Tracekit: OpenClaw's terminal action is not recorded well enough to decide it; "
                    "only list and close are supported. Run commands in an exec call instead.")
        need = None
        if name in ("read", "write", "edit", "apply_patch") and not (isinstance(ti.get("file_path"), str)
                                                                    and ti["file_path"]):
            need = "path Tracekit can resolve against the workspace"
        elif name == "web_fetch" and not (isinstance(ti.get("url"), str) and ti["url"]):
            need = "url"
        elif mapped == "Bash" and not (isinstance(ti.get("command"), str) and ti["command"]):
            need = "command or text"
        elif name == "exec" and mapped == "Bash" and not ti.get("workdir"):
            need = "working directory Tracekit can resolve"
        elif name == "process" and mapped == "Bash" and not (isinstance(ti.get("sessionId"), str) and ti["sessionId"]):
            need = "process sessionId"
        if need:
            return (f"Blocked by Tracekit: OpenClaw's {name[:64]} call names no {need}, which Tracekit decides it "
                    "on, so it can't decide this call.")
        if name == "process" and ti.get("action") in ("write", "paste", "send-keys"):
            action = "process " + ti["action"]
            instead = ("send plain text, each line ending in \\n. Use process kill to stop the process, or "
                       "process write with eof: true to end input after the write.")
            why = _typed("OpenClaw's", action, ti["command"], devin=True, instead=instead) or line and _typed(
                "OpenClaw's", action, line.replace(UNKNOWN, ""), devin=True, instead=instead)
            if why:
                return why
    return _blocked_tool(harness, name, raw)


def _twice(harness, name, ti):
    """The reason a typed-input call that names its terminal under two spellings (`TaskId` and `Task_Id`) is denied in
    the hook, else None: which one the harness reads decides which text a shell there joins it to."""
    terminal = _terminal(harness, name, ti)
    if terminal and terminal[1]:
        return (f"Blocked by Tracekit: the call names its terminal as {terminal[0]!r} and as {terminal[1][0]!r}, so "
                "Tracekit can't tell which text it types into; send the id once, under its own name.")
    return None


def _typed(who, name, text, devin=False, *, instead=None):
    """The reason text typed into a live terminal (Devin's write_to_process, Codex's write_stdin, agy's send_input,
    Hermes's process_manage, Copilot's write_bash and write_powershell; and a Devin exec command, should Devin type it)
    is denied in the hook, else None: a control character its line editor acts on or a history expansion (TYPED), or
    state it sets in the shell (_sets_state). Called on a call's own text and on the line it may complete
    (typed_line). Devin's, Copilot's and OpenClaw's are read as they type (`devin`); the others' once a line ends
    (\n, a Ctrl-O, a ^D that flushes it), so a key typed alone (q, y,
    Esc, Tab, an arrow) isn't held here, nor a ^C or ^D alone, which only interrupts or ends the program; the line a
    key alone left UNKNOWN (typed_rest) is the signer's to hold (the callers read it without that mark)."""
    typing = name != "exec"
    if typing and not devin and (not LINE_END.search(text) or NO_TEXT.fullmatch(text)):
        return None
    typed = TYPED["write_to_process" if typing else "exec"].search(text)
    if typed and typed.group().strip(" \t") in ("!", "^"):
        return (f"Blocked by Tracekit: {who} {name} types {typed.group().strip()!r}, which interactive bash expands "
                "from its history (a ! before a word, a ^ starting a line), so Tracekit can't read the line that runs; "
                "type the command itself.")
    state = _sets_state(text) if typing and not typed else None
    if state:
        return (f"Blocked by Tracekit: {who} {name} types {state[:64]!r}, which sets or replays state of the running "
                "shell (history, an alias, a function, a prompt string, a trap, a key binding, a builtin, a shell "
                "option, PATH or a sourced file) that changes what a later line runs, and Tracekit decides each call "
                "alone; type the commands themselves.")
    if typed:
        instead = instead or ("send plain text, each line ending in \\n "
                              "(a ^C clears a line an earlier call left such a key in).")
        return (f"Blocked by Tracekit: {who} {name} {'types' if typing else 'sends'} a control character "
                f"({typed.group()!r}), which a terminal's line editor acts on (erasing, discarding or completing "
                f"text), so Tracekit can't read the line that runs; {instead}")
    return None


def _terminal(harness, name, ti):
    """(the field a typed-input call names its terminal by, the other fields that spell it with other case or `_`),
    else None for a call that types into none. Devin's decoder may read a field in any case (DEVIN_PATH_KEY)."""
    key = TYPED_INTO.get((harness, name))
    if key is None:
        return None
    spell = key.casefold().replace("_", "")
    named = [k for k in ti if k == key or harness == "devin" and k.casefold() == key]
    return (named[0] if named else key), [k for k in ti if k.casefold().replace("_", "") == spell and k not in named]


def typed_line(harness, p, q):
    """For a pre-tool call that types into a terminal (TYPED_INTO): (where that terminal's unfinished typed text is
    kept, the text a shell there reads this call into: that text, then this call's, the call's own text), else None.
    q: the normalised payload."""
    ti = q.get("tool_input") if isinstance(q.get("tool_input"), dict) else {}
    name = _named(harness, str(p.get("toolName" if harness == "copilot" else "tool_name") or "")) \
        if harness != "antigravity" else "manage_task" * (str(ti.get("Action")).casefold() == "send_input")
    terminal, text = _terminal(harness, name, ti), ti.get("command")
    if terminal is None or not isinstance(text, str):
        return None
    shell_id = str(ti.get(terminal[0], ""))
    from . import client
    where = hashlib.sha256(f"{harness}|{q.get('session_id')}|{shell_id}".encode()).hexdigest()[:16]
    path = os.path.join(client.client_dir(), "runs", f"typed-{where}.json")
    try:
        with open(path, encoding="utf-8") as f:
            kept = json.load(f)["text"]
    except (OSError, ValueError, KeyError, TypeError):
        kept = ""
    return path, (kept if isinstance(kept, str) else "") + text, text


def unfinished(line):
    """What of typed text `line` the shell hasn't finished reading: all of it while a backslash ends it or a quote,
    backquote, heredoc, $( or ( is open in it, else its last line if no line end closes it (after a ^C, which drops
    the line being read)."""
    from .policy2 import shell
    line = line[line.rfind("\x03") + 1:]
    if CONTINUED.search(line):
        return line[-MAX_TYPED:]
    try:
        shell.analyse(line)
    except shell.ParseError as e:
        if any(s in str(e) for s in OPEN):
            return line[-MAX_TYPED:]
    except RecursionError:
        pass
    return line[line.rfind("\n") + 1:][-MAX_TYPED:]


def typed_rest(line, text, kept):
    """What a terminal keeps unfinished once a typed-input call ran (`line`: kept, the text earlier calls left, then
    `text`, the call's own). A call of keys alone (Esc, an arrow; KEYS), which a line editor acts on, leaves it as it
    was, and keys alone left after a line end are dropped: neither holds the lines that follow; but keys that put text
    in it the hook can't read (EDITS: completion, history) leave it UNKNOWN, so the line the next Enter runs is held.
    Keys among text stay with it, so the line they end up in is held (_typed) until a ^C drops it: the hook can't read
    what they did."""
    if KEYS.fullmatch(text) and not LINE_END.search(text) and "\x03" not in text:
        return kept + UNKNOWN * (bool(EDITS.search(text)) and not kept.endswith(UNKNOWN))
    rest = unfinished(line)
    return (UNKNOWN if EDITS.search(rest) else "") if KEYS.fullmatch(rest) else rest


def keep_typed(path, line, text):
    """After a typed-input call ran: keep what the shell hasn't finished reading (typed_rest) for the terminal's
    next."""
    rest = typed_rest(line, text, line[:len(line) - len(text)])
    with contextlib.suppress(OSError):
        if not rest:
            os.remove(path)
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"text": rest}, f)


def _not_text(q):
    """The v1 hook's reason to deny a mapped call `q` whose shell command isn't text, else None: the v1 policy would
    match its rules against the value's repr, not the line that runs. Codex's argv of strings is a line once mapped
    (tool); an argv with an item that isn't a string no agent sends, and the v2 signer holds it (TK-SHELL-PARSE)."""
    cmd = q["tool_input"].get("command") if q.get("tool_name") == "Bash" else None
    if cmd is None or isinstance(cmd, str):
        return None
    return (f"Blocked by Tracekit: the shell command isn't text ({json.dumps(cmd)[:200]}), so the policy can't read "
            "the line it runs; send the command as text.")


def run(harness, raw, stdout=None, stderr=None, event=None):
    """Handle one hook invocation (`event`: the hook event from the command line, or None). -> exit code. Writes the
    harness's expected stdout. A payload that is not a JSON object raises: entry answers it."""
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    p = json.loads(raw) if raw.strip() else {}
    if not isinstance(p, dict):
        raise ValueError("the hook payload is not a JSON object")
    p = dict(p, hook_event_name=event) if event else p
    is_pre = p.get("hook_event_name") in PRE or (harness == "goose" and p.get("event") in PRE) or (
        harness == "openhands" and not p.get("hook_event_name") and p.get("event_type") in PRE)
    q = normalise(harness, p)
    if q and (harness == "droid" and q["hook_event_name"] == "SubagentStop" or
              harness == "gptme" and q["hook_event_name"] == "PromptObserved" or
              harness in PLUGIN_TOOLS and q["hook_event_name"] == "UserPromptSubmit" or
              harness == "pi" and q["hook_event_name"] == "UserPromptSubmit" and q["source"] != "user"):
        q = None   # v1 has no untrusted prompt or sub-droid report observation
    if q is None:
        _reply(harness, stdout, True, "", is_pre)
        return 0
    typed = typed_line(harness, p, q) if is_pre else None
    if typed and typed[1] != typed[2]:   # also decided as the line a shell there would read it into
        q["tool_input"]["typed_line"] = typed[1]
    reason = (_blocked(harness, p, raw, typed and typed[1]) or _not_text(q)) if is_pre else None
    if (reason is None and is_pre and harness in ("openhands", "openclaw")
            and (q.get("tool_input") or {}).get("typed") is True):
        # the v2 engine holds a call marked typed for a person (TK-SHELL-PARSE); the v1 policy doesn't read the mark
        kind = "OpenHands terminal" if harness == "openhands" else "OpenClaw process"
        reason = (f"Blocked by Tracekit: this {kind} call is text typed into a command already running, a "
                  "key, a control character or a line left open, which runs with what came before or comes after it, "
                  "and Tracekit's v1 hook can't hold it for a person. Send the whole command in one call, or use the "
                  f"v2 hook (tracekit init --dev --v2 --agent {harness}), which holds it for approval.")
    err = Tee(stderr)
    if reason is not None:   # a call the hook can't decide as it runs: denied before the pipeline
        print(one_line(reason), file=err)
        code = 2
    else:
        H.AGENT_NAME = AGENT_NAMES[harness]
        H.APPROVAL_CAP_S = CLINE_WAIT_S if harness == "cline" else None   # Cline runs a call whose hook is late
        real_stdin, real_stderr = sys.stdin, sys.stderr
        sys.stdin, sys.stderr = io.StringIO(json.dumps(q)), err
        try:
            code = H.main(harness_reasoning=False)
        finally:
            sys.stdin, sys.stderr = real_stdin, real_stderr
    if code and harness in PAIRED and is_pre and q.get("tool_use_id"):   # a blocked call gets no post-tool event
        with contextlib.suppress(Exception):   # bookkeeping: never in the way of the answer
            _paired_ids(harness, q["session_id"], None, None, "pre", drop=q["tool_use_id"])
    if typed and not code:
        keep_typed(*typed)
    msg = err.getvalue().strip()
    _reply(harness, stdout, code == 0, msg, is_pre)
    return _exit(harness, 2 if code else 0, is_pre)


def _exit(harness, code, is_pre):
    """The exit status that carries a hook's answer (code: 0 allowed, else blocked). Codex blocks a pre-tool call at
    exit 2 with a reason on stderr, whatever a shell startup file printed to stdout; on Windows its hooks run under
    PowerShell, which hands it 2 as 1, so there the JSON deny _reply writes carries the block, at exit 0, the only
    status at which Codex reads it. Only a tool call is blocked: a failed prompt or result exits 1, since at 2 Gemini
    CLI erases the prompt or hides the result, and Codex and Cursor block them. Antigravity CLI reads an answer only
    from the JSON of a hook that exits 0 (any other status is a hook that failed, and a failed PostToolUse hook replaced
    the call's result with an error before agy 1.4.7): its hooks always exit 0. Cline reads a hook's answer only from
    its JSON (the CLI never reads the status; the extension runs the call when a hook exits otherwise without JSON):
    its hooks always exit 0 too."""
    if harness in ("antigravity", "cline"):
        return 0
    if code and not is_pre:
        return 1
    return 0 if harness in ("codex", "interpreter") and is_pre and os.name == "nt" else code


def _person_options(line):
    """The ways a Person line (sdk.client.stopped's: look, allow once, refuse, each a command in backticks) can be
    shown, longest first: all of it, without the look, the allow with the refuse said as a change to it (a command with
    a long interpreter path twice is more than fits), then the allow alone. Whole commands only."""
    clauses = re.split(r"(?<=`); ", line[len("Person: "):].removesuffix("."))
    allow = [c for c in clauses if c.startswith("allow once")]
    refuse = ["refuse with `reject` in place of `approve`"] if allow and any(
        c.startswith("refuse") for c in clauses) else []
    return list(dict.fromkeys(f"Person: {'; '.join(c)}." for c in (
        clauses, [c for c in clauses if not c.startswith("look")], allow + refuse, allow) if c))


def _unlook(line):
    """A Person line without its `look with …` command, which the link that ends the message does in its place."""
    if not line.startswith("Person: "):
        return line
    kept = [c for c in re.split(r"(?<=`); ", line[len("Person: "):].removesuffix(".")) if not c.startswith("look")]
    return f"Person: {'; '.join(kept)}." if kept else line


def _fit(lines, limit=500):
    """`lines` (a stop's first line, then its Why, Instead, Person and Agent lines, then any waiting line) in at most
    `limit` characters, in order, whole lines only: each line is kept if what comes before it leaves room, a Person
    line as far as its whole commands go (_person_options). When leaving the Instead line out shows more of the Person
    line, it is left out, since the person needs the commands more; the first line is cut at a space at worst."""
    head, *rest = lines
    if len(head) > limit:
        head = head[:limit - 1].rsplit(" ", 1)[0] + "…"

    def fill(rest):
        out, used = [head], len(head)
        for line in rest:
            for option in _person_options(line) if line.startswith("Person: ") else [line]:
                if used + 1 + len(option) <= limit:
                    out.append(option)
                    used += 1 + len(option)
                    break
            else:
                out.append(None)
        return out
    def person(out):
        return max((len(x) for x in out if x and x.startswith("Person: ")), default=0)
    out = max(fill(rest), fill([x for x in rest if not x.startswith("Instead: ")]), key=person)   # a tie: with Instead
    return "\n".join(x for x in out if x is not None)


def context_reply(harness, event, text, say=""):
    """The JSON `harness`'s hook prints to add `text` to the model's context at `event` (Claude Code's name for it),
    in the shape its own documentation gives (Cursor's sessionStart: additional_context; OpenHands' UserPromptSubmit:
    a top-level additionalContext, as is what the OpenCode and Kilo Code plugin reads; Gemini CLI's:
    hookSpecificOutput.additionalContext, which its page gives with no event name; the others': that with the event's
    name), with the person's `say` line where the app has a systemMessage."""
    if harness == "cursor":
        return {"additional_context": text}
    if harness in ("openhands", "gptme", "opencode", "kilo"):   # the last three: what their Tracekit plugin reads
        return {"additionalContext": text}
    out = {"additionalContext": text} if harness == "gemini" else {"hookEventName": event, "additionalContext": text}
    return {"hookSpecificOutput": out, **({"systemMessage": say} if say else {})}


def _reply(harness, stdout, allowed, msg, is_pre, shown=None):
    # a block message in at most 500 characters, whole lines only (_fit). The hook's outcome, its last line and the lines
    # that go on from it (sdk.client.stopped's: Why, Instead, Person, Agent), goes first (before a waiting line); a
    # longer one loses its last lines, never half of one. A `[see it: …]` last line (claude_code._block, for an app whose
    # block reason the model reads too) is the `tracekit view --dev` pointer, kept whole after them.
    # `shown`: what claude_code.handle left for the person (OUT): `say`, lines for the app's message field, and `link`,
    # a block's link with the viewer's token, which goes only in a field the model doesn't read; built only when there is
    # something to say, so an ordinary call writes what it did
    shown = shown or {}
    if allowed and shown.get("context"):   # text the hook adds to the model's context (claude_code.NOTICE_EVENTS)
        stdout.write(json.dumps(context_reply(harness, *shown["context"], " ".join(shown.get("say", ())))))
        stdout.flush()
        return
    lines = msg.split("\n")
    link = lines.pop() if len(lines) > 1 and lines[-1].startswith("[see it: ") else ""   # (one_line would defuse it)
    lines = [_unlook(one_line(x)) if link else one_line(x) for x in lines]
    start = max((i for i, x in enumerate(lines) if not x.startswith(STOPPED_LINES)), default=0)
    msg = _fit([*lines[start:], *lines[:start]], 500 - len(link) - bool(link)) + (f"\n{link}" if link else "")
    say = " ".join(shown.get("say", ()))   # each already one line, its link the signer's (one_line would defuse it)
    head = msg.split("\n")[0]
    apart = {"systemMessage": f"{head} {shown['link']}"} if shown.get("link") else {}
    if harness == "cursor":
        if is_pre:   # the person's message keeps its 500 with the link: the lines are fitted to what the link leaves
            user = (_fit([*lines[start:], *lines[:start]], 500 - len(shown["link"]) - 1) + f"\n{shown['link']}"
                    if shown.get("link") else msg)
            stdout.write(json.dumps({"permission": "allow"} if allowed else
                                    {"permission": "deny", "user_message": user, "agent_message": msg}))
        else:
            stdout.write("{}")
    elif harness == "gemini":
        # stdout must be JSON only; a deny only for a tool call
        stdout.write(json.dumps({"systemMessage": say} if allowed and say else {} if allowed or not is_pre else
                                {"decision": "deny", "reason": msg, **apart}))
    elif harness == "antigravity":
        # agy reads stdout as its hook result message: only documented fields (another fails the hook), on every event.
        # `allow` leaves the call to agy's own permissions, as the other hooks' exit 0 does
        stdout.write(json.dumps({} if not is_pre else {"decision": "allow"} if allowed else
                                {"decision": "deny", "reason": msg or "Blocked by Tracekit"}))
    elif harness == "cline":
        # a cancel stops Cline's whole task, not only the call (the CLI and the extension both turn it into a stop)
        stdout.write(json.dumps({} if allowed or not is_pre else
                                {"cancel": True, "errorMessage": msg or "Blocked by Tracekit"}))
    elif harness == "copilot" and not allowed and is_pre:
        # Copilot denies the call at any exit but 0, and shows the reason only from this JSON (1.0.107)
        stdout.write(json.dumps({"permissionDecision": "deny", "permissionDecisionReason": msg or "Blocked by Tracekit"}))
    elif harness in ("codex", "interpreter", "droid", "codebuddy") and not allowed and is_pre:
        stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                                        "permissionDecisionReason": msg or "Blocked by tracekit"}, **apart}))
    elif allowed and say:   # a message on a call that runs
        stdout.write(json.dumps({"systemMessage": say}))
    stdout.flush()


# ------------------------------------------------------------------ installer

def config_path(harness, project=None, home=None):
    """The hook config of `harness`: a project's (project) or a user's (home, default ~), which differ for OpenCode,
    whose 1.0 releases load plugins from plugin/ only (plugins/ from 1.1.1). This user's Codex reads $CODEX_HOME in place
    of ~/.codex, by its real path (codex-rs find_codex_home_from_env), which keys the hooks' trust; ~/.codex as it is.
    lean: another user's (home) is ~/.codex: their CODEX_HOME isn't known here"""
    base = project or home or os.path.expanduser("~")
    if harness == "gptme":
        return os.path.join(home or os.path.expanduser("~"), ".config", "gptme", "config.toml")
    if harness == "jcode":   # $JCODE_HOME/config.toml when it is set, else ~/.jcode/config.toml (jcode-base config.rs)
        return os.path.join((None if home else os.environ.get("JCODE_HOME")) or
                            os.path.join(home or os.path.expanduser("~"), ".jcode"), "config.toml")
    codex = os.path.realpath(os.environ["CODEX_HOME"]) if not (project or home) and os.environ.get("CODEX_HOME") \
        else os.path.join(base, ".codex")
    # Open Interpreter, a Codex fork, reads $INTERPRETER_HOME in place of ~/.openinterpreter, and never CODEX_HOME
    oi = os.path.realpath(os.environ["INTERPRETER_HOME"]) \
        if not (project or home) and os.environ.get("INTERPRETER_HOME") else os.path.join(base, ".openinterpreter")
    # Qwen Code reads a user's settings from $QWEN_HOME, ~ expanded, in place of ~/.qwen (qwen-code 0.28.0
    # getGlobalQwenDirLite)
    qwen = os.path.abspath(os.path.expanduser(os.environ["QWEN_HOME"])) \
        if not (project or home) and os.environ.get("QWEN_HOME") else os.path.join(base, ".qwen")
    xdg = (None if home else os.environ.get("XDG_CONFIG_HOME")) or os.path.join(base, ".config")
    # CodeBuddy Code reads its user settings from $CODEBUDDY_CONFIG_DIR, and a project's from
    # $CODEBUDDY_PROJECT_CONFIG_DIR (absolute, or in the project), when each is set to more than blanks
    moved = os.environ.get("CODEBUDDY_PROJECT_CONFIG_DIR" if project else "CODEBUDDY_CONFIG_DIR", "")
    codebuddy = os.path.join(project, moved.strip()) if project and moved.strip() else moved \
        if not home and moved.strip() else os.path.join(base, ".codebuddy")
    return {"codex": os.path.join(codex, "hooks.json"), "interpreter": os.path.join(oi, "hooks.json"),
            "cursor": os.path.join(base, ".cursor", "hooks.json"),
            "codebuddy": os.path.join(codebuddy, "settings.json"),
            "gemini": os.path.join(base, ".gemini", "settings.json"),
            "goose": os.path.join(base, ".agents", "plugins", "tracekit", "hooks", "hooks.json"),
            "qwen": os.path.join(qwen, "settings.json"),
            "droid": os.path.join(base, ".factory", "hooks.json"),
            # OpenClaw loads a plugin from <state dir>/extensions/<plugin id>/ (openclaw plugins list: "global:
            # tracekit-recorder/dist/index.js" for a plugin there; 2026.11.10). `openclaw plugins install --help`
            # and `plugins --help` show no project or workspace scope, so a project and a user share this path
            # lean: another state directory (if OpenClaw has a way to move it) is not read here
            "openclaw": os.path.join(home or os.path.expanduser("~"), ".openclaw", "extensions", "tracekit",
                                     "index.js"),
            "antigravity": os.path.join(base, ".agents", "hooks.json") if project else
                           os.path.join(base, ".gemini", "config", "hooks.json"),
            "opencode": os.path.join(base, ".opencode", "plugin", "tracekit.js") if project else
                        os.path.join(xdg, "opencode", "plugin", "tracekit.js"),
            # Kilo reads the plugin/ folder of each of its config directories: a project's .kilo (or .kilocode), and
            # $XDG_CONFIG_HOME (else ~/.config)/kilo; not OpenCode's (packages/opencode/src/config/paths.ts)
            "kilo": os.path.join(base, ".kilo", "plugin", "tracekit.js") if project else
                    os.path.join(xdg, "kilo", "plugin", "tracekit.js"),
            # Crush reads ./crush.json in a project, else its GlobalConfig(): $CRUSH_GLOBAL_CONFIG/crush.json, or
            # $XDG_CONFIG_HOME (else ~/.config; Windows %USERPROFILE%\.config)/crush/crush.json
            "crush": os.path.join(base, "crush.json") if project else
                     os.path.join((None if home else os.environ.get("CRUSH_GLOBAL_CONFIG")) or
                                  os.path.join(xdg, "crush"), "crush.json"),
            # Devin's project hooks file is the event map itself; its user config (Windows: %APPDATA%\devin) nests
            # them under `hooks`
            "devin": os.path.join(base, ".devin", "hooks.v1.json") if project else
                     os.path.join(os.environ["APPDATA"], "devin", "config.json")
                     if os.name == "nt" and not home and os.environ.get("APPDATA") else
                     os.path.join(base, ".config", "devin", "config.json"),
            # Cline's CLI and VS Code extension both read ~/Documents/Cline/Hooks and a workspace's .clinerules/hooks: a
            # hook is a file named after its event (on Windows the extension runs <event>.ps1). Its PreToolUse stands
            # for the set _install_cline writes
            "cline": os.path.join(base, ".clinerules", "hooks", CLINE_FILE) if project else
                     os.path.join(base, "Documents", "Cline", "Hooks", CLINE_FILE),
            # the OpenHands CLI (1.16.0 as released, on SDK 1.21.0; its main is on 1.28.1) reads
            # <working dir>/.openhands/hooks.json, else
            # ~/.openhands/hooks.json, the first that exists (HookConfig.load); $OH_PERSISTENCE_DIR is honoured on SDK
            # main only, so it isn't followed here
            "openhands": os.path.join(base, ".openhands", "hooks.json"),
            # Copilot CLI runs every hooks file in a repository's .github/hooks and in its home's hooks/ ($COPILOT_HOME,
            # else ~/.copilot): Tracekit's own file
            "copilot": os.path.join(base, ".github", "hooks", "tracekit.json") if project else
                       os.path.join((None if home else os.environ.get("COPILOT_HOME")) or
                                    os.path.join(base, ".copilot"), "hooks", "tracekit.json"),
            # Kiro CLI runs every hook file in a project's .kiro/hooks, and in ~/.kiro/hooks from CLI V3: Tracekit's is
            # a file of its own there
            "kiro": os.path.join(base, ".kiro", "hooks", "tracekit.json"),
            # Pi loads ~/.pi/agent/extensions/*.ts, and a trusted project's .pi/extensions/*.ts (docs/extensions.md);
            # $PI_CODING_AGENT_DIR, ~ expanded, in place of ~/.pi/agent when it is set (config.ts getAgentDir)
            "pi": os.path.join(base, ".pi", "extensions", "tracekit.ts") if project else
                  os.path.join(os.path.abspath(os.path.expanduser(os.environ["PI_CODING_AGENT_DIR"]))
                               if not home and os.environ.get("PI_CODING_AGENT_DIR") else
                               os.path.join(base, ".pi", "agent"), "extensions", "tracekit.ts")}[harness]


CODEX_SUMMARY = "model_reasoning_summary"   # Codex's reasoning.summary for the Responses API: auto|concise|detailed|none
_TOML_KEY = re.compile(r"^\s*model_reasoning_summary\s*=\s*([^#]*)")
_TOML_TABLE = re.compile(r"^\[\[?[^\]]+\]\]?\s*(#.*)?$")


def codex_summary(text):
    """The top-level model_reasoning_summary a Codex config.toml's text sets (its value, unquoted), else None."""
    # lean: a line scan, not a TOML parser (Python 3.9 has none): a profile's own setting and a key inside a
    # multi-line string are not read; parse the file if configs that tangled show up
    for line in text.splitlines():
        if _TOML_TABLE.match(line):
            return None
        m = _TOML_KEY.match(line)
        if m:
            return m.group(1).strip().strip("'\"")
    return None


CODEX_LINE = f'{CODEX_SUMMARY} = "auto"   # set by tracekit init; tracekit uninstall removes this line\n'


def _check_toml(text, path):
    """SettingsError unless `text`, config.toml with CODEX_LINE added, parses and sets it at the top level."""
    # lean: Python 3.9 and 3.10 have no TOML parser, so there codex_summary's line scan alone decides; a top-level key
    # after a multi-line array line that looks like a table header gets a second one; require 3.11 to close it
    try:
        from . import tomlsafe as tomllib
    except ImportError:
        return
    try:
        ok = tomllib.loads(text).get(CODEX_SUMMARY) == "auto"
    except ValueError:
        ok = False
    if not ok:
        from .install import SettingsError
        raise SettingsError(f"{path} is TOML Tracekit can't add {CODEX_SUMMARY} to safely; Tracekit did not change "
                            f"it. Set {CODEX_SUMMARY} = \"auto\" at its top level yourself, or run init again with "
                            "--no-thinking-summaries.")


def codex_reasoning(hooks_path, uninstall=False):
    """Turn Codex's reasoning summaries on: CODEX_LINE as the first line of the config.toml beside `hooks_path` (a
    top-level key wherever the file's tables and arrays are; the file created if missing), unless the file sets one,
    whatever its value. Unset, Codex uses its model catalog's default, `none` for its current models. uninstall: remove
    CODEX_LINE again, if it is still there unchanged. -> [config path, the value set now, whether init changed it]."""
    from .deploy import files
    from .install import SettingsError
    path = os.path.join(os.path.dirname(os.path.abspath(hooks_path)), "config.toml")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        d = files.open_dir(os.path.dirname(path))
        try:
            raw = files.read(d, "config.toml")
            txt = "" if raw is None else raw.decode("utf-8")
            value, lines = codex_summary(txt), txt.splitlines(keepends=True)
            if uninstall:
                if CODEX_LINE not in lines:
                    return [path, value, False]
                lines.remove(CODEX_LINE)
            elif value is not None:
                return [path, value, False]
            else:
                lines.insert(0, CODEX_LINE)
                _check_toml("".join(lines), path)
            mode = os.stat(path).st_mode & 0o777 if raw is not None else 0o600
            if raw is not None:
                files.backup(d, "config.toml", raw)
            files.write(d, "config.toml", "".join(lines).encode("utf-8"), mode)
        finally:
            files.close(d)
    except files.UnsafePath as e:
        raise SettingsError(f"{path}: {e}. Set {CODEX_SUMMARY} = \"auto\" at the top of the config.toml Codex reads, "
                            "or run init again with --no-thinking-summaries.") from e
    except (OSError, UnicodeDecodeError) as e:
        raise SettingsError(f"{path} can't be read ({e}); Tracekit did not change it.") from e
    return [path, None if uninstall else "auto", True]


def reasoning_line(path, value, changed):
    """What init says about Codex's reasoning summaries (codex_reasoning's answer)."""
    if value != "none":
        return (f"Codex reasoning summaries: on ({CODEX_SUMMARY} = \"{value}\" in {path}"
                + (", set by init" if changed else "") + "), so `tracekit analyze --v2` can read the model's reasoning; "
                "init --no-thinking-summaries leaves the setting alone")
    return (f"Codex reasoning summaries: off ({path} sets {CODEX_SUMMARY} to \"none\"): `tracekit analyze --v2` can't read "
            "the model's reasoning; set it to \"auto\" to check it")


# what each harness that keeps Codex's hook trust is called, its command and the variable that moves its home
TRUSTING = {"codex": ("Codex", "codex", "CODEX_HOME"),
            "interpreter": ("Open Interpreter", "interpreter", "INTERPRETER_HOME")}


def codex_trust_store(home=None, harness="codex"):
    """The config.toml where Codex records which hooks a person trusted (in /hooks): this user's Codex home's
    ($CODEX_HOME, else ~/.codex), or that of the user whose home is `home`. Open Interpreter, a Codex fork, records it
    the same way in its own home ($INTERPRETER_HOME, else ~/.openinterpreter)."""
    return os.path.join(os.path.dirname(config_path(harness, home=home)), "config.toml")


def codex_trust_line(user=None, home=None, harness="codex"):
    """What init says last for Codex (or Open Interpreter): it runs a hook only once a person trusted it as it is now,
    and skips it until then; the interactive CLI asks at startup, `exec` says nothing (learn.chatgpt.com/docs/hooks;
    codex-rs tui startup_hooks_review.rs); doctor's D-CODEX-HOOK-TRUST (D-INTERPRETER-HOOK-TRUST) checks. user, home:
    system mode's agent user."""
    name, cmd, var = TRUSTING[harness]
    run = f"As {user}, run" if user else "Run"
    if not user and os.environ.get(var):   # the one that reads it, not one that reads its default home
        run += f" {cmd} with {var}={os.environ[var]}"
    else:
        run += f" {cmd}"
    # the Python open-interpreter (0.4.x, pip install open-interpreter) installs an `interpreter` command too, and
    # runs no hooks
    old = (". These hooks are for Open Interpreter 0.0.x (the Rust CLI); the Python open-interpreter 0.4.x runs no "
           "hooks, so Tracekit sees none of its calls") if harness == "interpreter" else ""
    return (f"next, trust these hooks in {name}: it runs none of them until a person has, so until then no {name} call "
            f"is recorded or decided. {run} in a terminal, type /hooks and trust Tracekit's hooks ({name} records that "
            f"in {codex_trust_store(home, harness)}). Interactive {cmd} also asks at startup whenever they are new or "
            f"changed (as after tracekit init); `{cmd} exec` never asks and skips them without a word. `tracekit "
            "doctor` says whether they are trusted" + old)


def _version(cmd):
    """"v2" for the v2 hook's command, "v1" for the v1 hook's, else None."""
    cmd = cmd if isinstance(cmd, str) else ""
    return "v2" if V2_MODULE in cmd else "v1" if "tracekit.agent_hooks" in cmd else None


def _plugin_marker(harness):
    return f"// Installed by Tracekit; tracekit uninstall --agent {harness} removes this file."


def _opencode_plugin(python, v2, harness="opencode"):
    """The local OpenCode plugin (Kilo's too: harness), in the forms OpenCode 1.x and 2.x load: the named export 1.x
    reads, and the default export {id, setup} 2.x requires (packages/core/src/plugin/module.ts), whose `server` is the
    1.x plugin. OpenCode runs plugins with Bun and awaits a before hook, so the hook's process, spawned without blocking
    OpenCode's event loop (parallel calls are decided at once), holds the call until Tracekit allows or denies it (or a
    person approves it); one that doesn't answer in time is killed and its call blocked. Each event's command names the
    event, and runs the hook as install._hook_command does (python, or this interpreter). The prompt hook's reply, when
    it has text to add (the notice that the session is recorded: claude_code.NOTICE_EACH_PROMPT), is kept per session
    and added to each model request through the app's system-context hook, since it isn't kept in the transcript."""
    from .install import _dev_hook_argv
    module = V2_MODULE if v2 else "tracekit.agent_hooks"
    commands = {ev: [python, "-I", "-m", module, harness, ev] if python else
                _dev_hook_argv(module, "entry", (harness, ev))
                for ev in ("tool.execute.before", "tool.execute.after", "session.prompt", "session.deleted")}
    batch_error = json.dumps(_opencode_batch_reason(harness))
    return f'''{_plugin_marker(harness)}
const commands = {json.dumps(commands)};
// above the most a hook takes to answer, a held call's approval wait included (Tracekit's APPROVAL_WAIT_S), as the
// other coding agents' pre-tool timeout: a hook still running then hung, so it is killed and its call blocked
const KILL_MS = 600000;
// a prompt waits this long for its hook's text; later the prompt goes on without it, and a late reply serves the next request
const NOTICE_WAIT_MS = 5000;
// lean: a session's text lives as long as the server, one short string per session (a deleted session's is dropped in 2.x)
const notices = new Map();   // sessionID -> the text its prompt hook last gave

async function tracekit(event, input, toolInput, toolResponse, more) {{
  const payload = {{
    hook_event_name: event,
    session_id: input.sessionID,
    tool_use_id: input.callID,
    tool_name: input.tool,
    tool_input: toolInput,
    tool_response: toolResponse,
    cwd: input.cwd,
    ...more,
  }};
  let timer, killed = false;
  try {{
    const hook = Bun.spawn({{
      cmd: commands[event],
      cwd: input.cwd,
      stdin: new TextEncoder().encode(JSON.stringify(payload)),
      stdout: event === "session.prompt" ? "pipe" : "ignore",
      stderr: "pipe",
    }});
    timer = setTimeout(() => {{ killed = true; hook.kill("SIGKILL"); }}, KILL_MS);
    const [message, output] = await Promise.all([new Response(hook.stderr).text(), new Response(hook.stdout).text(),
                                                 hook.exited]);
    return killed ? {{ code: 1, message: `[tracekit] the hook did not answer in ${{KILL_MS / 1000}} s: stopped` }}
      : {{ code: hook.exitCode, message: message.trim(), output }};
  }} catch (error) {{
    return {{ code: 1, message: `[tracekit] hook error (${{error}})` }};
  }} finally {{
    clearTimeout(timer);
  }}
}}

// The session's prompt, recorded; the hook's `additionalContext` (a non-empty string, from a hook that exited 0) is what
// each request of the session then carries, and any other reply takes it away. A prompt with no text (an image only) is
// neither recorded nor answered, so it keeps the session's text. Never throws and never holds the prompt past
// NOTICE_WAIT_MS
async function recordPrompt(sessionID, cwd, prompt) {{
  let wait;
  try {{
    if (!sessionID || !prompt) return;
    const asked = tracekit("session.prompt", {{ sessionID, cwd }}, undefined, undefined, {{ prompt }}).then((result) => {{
      if (result.code !== 0) console.error(result.message);
      let text;
      try {{ text = result.code === 0 && JSON.parse(result.output).additionalContext; }} catch (error) {{}}
      if (typeof text === "string" && text) notices.set(sessionID, text); else notices.delete(sessionID);
    }});
    await Promise.race([asked, new Promise((done) => {{ wait = setTimeout(done, NOTICE_WAIT_MS); }})]);
  }} catch (error) {{
    console.error(`[tracekit] the prompt was not recorded (${{error}})`);
  }} finally {{
    clearTimeout(wait);
  }}
}}

export const TracekitPlugin = async ({{ directory }}) => ({{
  // Kilo's and OpenCode 1.x's prompt (OpenCode 2.x's is ctx.session.hook below); its parts are only read. Only what the
  // person typed: Kilo's synthetic parts (a mentioned file's Read call and its whole text) are left out
  "chat.message": async (input, output) => {{
    await recordPrompt(input?.sessionID, directory, (output?.parts ?? [])
      .filter((part) => part.type === "text" && !part.synthetic).map((part) => part.text).join("\\n"));
  }},
  "experimental.chat.system.transform": async (input, output) => {{
    try {{
      const text = notices.get(input?.sessionID);
      if (text) output.system.push(text);
    }} catch (error) {{
      console.error(`[tracekit] the notice was not added (${{error}})`);
    }}
  }},
  "tool.execute.before": async (input, output) => {{
    if (input.tool === "batch") {{   // OpenCode runs the calls inside a batch with no plugin hooks
      throw new Error({batch_error});
    }}
    const result = await tracekit("tool.execute.before", {{ ...input, cwd: directory }}, output.args);
    if (result.code !== 0) {{   // blocked (2), or the hook could not decide the call: it doesn't run
      throw new Error(result.message || "Blocked by Tracekit: the hook could not decide this call");
    }}
  }},
  "tool.execute.after": async (input, output) => {{
    const result = await tracekit("tool.execute.after", {{ ...input, cwd: directory }}, input.args, output);
    if (result.code !== 0) console.error(result.message);
  }},
}});

// OpenCode 2.x loads a plugin only from its default export, {{id, setup}}: without it, it logs a warning and runs every
// call undecided. 1.x reads that object's server (its plugin above); a throw in execute.before blocks the call there too
export default {{
  id: "tracekit",
  server: TracekitPlugin,
  setup: async (ctx) => {{
    const call = (event) => ({{ sessionID: event.sessionID, callID: event.id, tool: event.tool,
                               cwd: ctx.location.directory }});
    await ctx.tool.hook("execute.before", async (event) => {{
      const result = await tracekit("tool.execute.before", call(event), event.input);
      if (result.code !== 0) throw new Error(result.message || "Blocked by Tracekit: the hook could not decide this call");
    }});
    await ctx.tool.hook("execute.after", async (event) => {{
      const result = await tracekit("tool.execute.after", call(event), event.input,
                                    event.status === "completed" ? event.result : {{ error: event.error }});
      if (result.code !== 0) console.error(result.message);
    }});
    try {{   // registered after the tool hooks: an OpenCode without these hooks still decides each call
      // each prompt as OpenCode admits it, once per message (a concurrent submission of one id runs the hook again).
      // The draft is only read, never changed, and a hook that fails never stops the prompt
      // lean: the ids live as long as the server, one per prompt
      const prompted = new Set();
      await ctx.session.hook("prompt", async (event) => {{
        try {{
          if (prompted.has(event.messageID)) return;
          prompted.add(event.messageID);
          await recordPrompt(event.sessionID, ctx.location.directory, event.prompt.text);
        }} catch (error) {{
          console.error(`[tracekit] the prompt was not recorded (${{error}})`);
        }}
      }});
      // runs before each model request of the agent loop; what it pushes into `system` is not kept in the transcript.
      // Its own try: an OpenCode without the hook still records prompts and session ends
      try {{
        await ctx.session.hook("context", async (event) => {{
          try {{
            const text = notices.get(event.sessionID);
            if (text) event.system.push({{ type: "text", text }});
          }} catch (error) {{
            console.error(`[tracekit] the notice was not added (${{error}})`);
          }}
        }});
      }} catch (error) {{
        console.error(`[tracekit] the notice that the session is recorded is not given (${{error}})`);
      }}
      // a deleted session is over, so its run closes; OpenCode 2.x sends plugins no other session end
      const ended = new AbortController();
      (async () => {{
        for await (const event of ctx.event.subscribe({{ types: ["session.deleted"], signal: ended.signal }})) {{
          notices.delete(event.data.sessionID);
          const result = await tracekit("session.deleted", {{ sessionID: event.data.sessionID,
                                                              cwd: ctx.location.directory }});
          if (result.code !== 0) console.error(result.message);
        }}
      }})().catch((error) => {{
        if (!ended.signal.aborted) console.error(`[tracekit] session ends are not recorded (${{error}})`);
      }});
      return () => ended.abort();
    }} catch (error) {{
      console.error(`[tracekit] prompts and session ends are not recorded (${{error}})`);
    }}
  }},
}};
'''


def _install_opencode(path, uninstall=False, v2=False, python=None, harness="opencode"):
    """Install one owned local plugin without overwriting an OpenCode (or Kilo, or Pi) plugin that is not Tracekit's."""
    from .deploy import files
    from .install import SettingsError
    path = os.path.abspath(path)
    if uninstall and not os.path.lexists(path):   # nothing to remove: no directory made for it either
        return path
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        d = files.open_dir(os.path.dirname(path))
        try:
            name = os.path.basename(path)
            raw = files.read(d, name)
            try:
                text = raw.decode("utf-8") if raw is not None else ""
            except UnicodeDecodeError as e:
                raise SettingsError(f"{path} is not UTF-8; Tracekit did not change it.") from e
            if raw is not None and _plugin_marker(harness) not in text:
                raise SettingsError(f"{path} is not Tracekit's plugin; Tracekit did not change it.")
            old = _version(text)
            plugin = None if uninstall else (_pi_extension(python, v2) if harness == "pi" else
                                             _opencode_plugin(python, v2, harness)).encode("utf-8")
            if raw not in (None, plugin):
                files.backup(d, name, raw)
            if uninstall:
                if raw is not None:
                    target = name if isinstance(d, int) else path
                    os.unlink(target, **({"dir_fd": d} if isinstance(d, int) else {}))
            elif raw != plugin:
                files.write(d, name, plugin, 0o600)
        finally:
            files.close(d)
    except (files.UnsafePath, OSError) as e:
        raise SettingsError(f"{path}: {e}") from e
    _said(path, {old} - {None}, uninstall, v2)
    return path


PI_EXTENSION = r"""__MARKER__
import { spawn } from "node:child_process";

const commands = __COMMANDS__;
// above the most a hook takes to answer, a held call's approval wait included (Tracekit's APPROVAL_WAIT_S), as the
// other coding agents' pre-tool timeout: a hook still running then hung, so it is killed and its call blocked
const KILL_MS = 600000;

type Answer = { code: number; message: string };

function tracekit(event: string, cwd: string, payload: Record<string, unknown>): Promise<Answer> {
  return new Promise((resolve) => {
    let done = false, stderr = "";
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = (answer: Answer) => { if (!done) { done = true; clearTimeout(timer); resolve(answer); } };
    try {
      const argv = commands[event];
      // a held call's hook waits for its approval only when it is told how long (TRACEKIT_APPROVAL_WAIT, seconds)
      const env = { TRACEKIT_APPROVAL_WAIT: "__WAIT__", ...process.env };
      const child = spawn(argv[0], argv.slice(1), { cwd, env, stdio: ["pipe", "ignore", "pipe"], windowsHide: true });
      timer = setTimeout(() => {
        child.kill("SIGKILL");
        finish({ code: 1, message: `[tracekit] the hook did not answer in ${KILL_MS / 1000} s: stopped` });
      }, KILL_MS);
      child.stderr.on("data", (chunk) => { stderr = (stderr + chunk).slice(-4096); });
      child.on("error", (error) => finish({ code: 1, message: `[tracekit] hook error (${error})` }));
      child.on("close", (code) => finish({ code: code === null ? 1 : code, message: stderr.trim() }));
      child.stdin.on("error", () => {});
      child.stdin.end(JSON.stringify({ hook_event_name: event, ...payload }));
    } catch (error) {
      finish({ code: 1, message: `[tracekit] hook error (${error})` });
    }
  });
}

// the session's id is the run, its file the transcript; cwd is where Pi's tools resolve a relative path
function session(ctx: any): Record<string, unknown> {
  return { session_id: ctx.sessionManager.getSessionId(), transcript_path: ctx.sessionManager.getSessionFile(),
           cwd: ctx.cwd, model: ctx.model?.id };
}

// an event that is only recorded never stops Pi: what went wrong is shown, and Pi goes on
async function record(event: string, ctx: any, fields: Record<string, unknown>) {
  try {
    const answer = await tracekit(event, ctx.cwd, { ...session(ctx), ...fields });
    if (answer.code !== 0 && answer.message) ctx.ui.notify(answer.message, "warning");
  } catch (error) {
    ctx.ui.notify(`[tracekit] the ${event} event was not recorded (${error})`, "warning");
  }
}

export default function (pi: any) {
  // Pi awaits tool_call and blocks the call when a handler throws, so a hook that can't answer blocks it too
  pi.on("tool_call", async (event: any, ctx: any) => {
    const answer = await tracekit("tool_call", ctx.cwd, {
      ...session(ctx), tool_name: event.toolName, tool_use_id: event.toolCallId, tool_input: event.input,
      parent_tool_use_id: event.parentToolCallId,
    });
    if (answer.code !== 0) {   // blocked (2), or the hook could not decide the call: it doesn't run
      return { block: true, reason: answer.message || "Blocked by Tracekit: the hook could not decide this call" };
    }
  });
  pi.on("tool_result", (event: any, ctx: any) => record("tool_result", ctx, {
    tool_name: event.toolName, tool_use_id: event.toolCallId, tool_input: event.input,
    parent_tool_use_id: event.parentToolCallId, tool_response: { content: event.content }, is_error: event.isError,
  }));
  // the prompt as typed, before Pi expands a skill or template in it; source says who sent it
  pi.on("input", (event: any, ctx: any) => record("input", ctx, { prompt: event.text, source: event.source }));
  pi.on("session_start", (event: any, ctx: any) => record("session_start", ctx, { reason: event.reason }));
  pi.on("session_shutdown", (event: any, ctx: any) => record("session_shutdown", ctx, { reason: event.reason }));
}
"""


def _pi_extension(python, v2):
    """Pi's extension tracekit.ts (Pi loads TypeScript as it is): tool_call spawns the hook without blocking Pi's event
    loop and returns {block: true, reason} unless it exits 0, and blocks after 600 s; tool_result, input, session_start
    and session_shutdown are recorded. The hook runs as install._hook_command does (python, or this interpreter)."""
    from .install import _dev_hook_argv
    from .integrations.claude_code import APPROVAL_WAIT_S
    module = V2_MODULE if v2 else "tracekit.agent_hooks"
    commands = {ev: [python, "-I", "-m", module, "pi", ev] if python else _dev_hook_argv(module, "entry", ("pi", ev))
                for ev in PI_EVENTS}
    return PI_EXTENSION.replace("__WAIT__", str(APPROVAL_WAIT_S)).replace("__MARKER__", _plugin_marker("pi")).replace(
        "__COMMANDS__", json.dumps(commands))


OPENCLAW_PLUGIN = r"""__MARKER__
import { spawn } from "node:child_process";
const commands = __COMMANDS__;
// The hook's approval wait fits inside this budget. OpenClaw also uses it for the handler unless the operator
// overrides the timeout in plugin settings.
const KILL_MS = 600000;

function tracekit(event, payload) {
  return new Promise((resolve) => {
    let done = false, timer, stderr = "";
    const finish = (result) => { if (!done) { done = true; clearTimeout(timer); resolve(result); } };
    try {
      const argv = commands[event];
      // a held call's hook waits for its approval only when it is told how long (TRACEKIT_APPROVAL_WAIT, seconds)
      const env = { TRACEKIT_APPROVAL_WAIT: "__WAIT__", ...process.env };
      const child = spawn(argv[0], argv.slice(1), { cwd: process.cwd(), env, stdio: ["pipe", "ignore", "pipe"] });
      timer = setTimeout(() => {
        child.kill("SIGKILL");
        finish({ code: 1, message: `[tracekit] the hook did not answer in ${KILL_MS / 1000} s: stopped` });
      }, KILL_MS);
      child.stderr.on("data", (chunk) => { stderr = (stderr + chunk).slice(-4096); });
      child.on("error", (error) => finish({ code: 1, message: `[tracekit] hook error (${error})` }));
      child.on("close", (code) => finish({ code: code === null ? 1 : code, message: stderr.trim() }));
      child.stdin.on("error", () => {});
      child.stdin.end(JSON.stringify({ hook_event_name: event, ...payload }));
    } catch (error) {
      finish({ code: 1, message: `[tracekit] hook error (${error})` });
    }
  });
}

export default {
  id: "tracekit",
  name: "Tracekit",
  description: "Tracekit hooks: policy gates and signed records for OpenClaw tool calls.",
  register(api) {
    // lean: the public tool context has no cwd; use the configured workspace until it exposes the run's cwd.
    const context = (event, ctx) => ({
      session_id: ctx?.sessionId, tool_use_id: event.toolCallId, tool_name: event.toolName,
      tool_kind: event.toolKind ?? ctx?.toolKind,
      cwd: ctx?.agentId ? api.runtime?.agent?.resolveAgentWorkspaceDir?.(api.config, ctx.agentId) : undefined,
    });
    api.on("before_tool_call", async (event, ctx) => {
      const fields = context(event, ctx);
      const codeMode = event.toolName === "exec" && fields.tool_kind === "code_mode_exec";
      const params = { ...event.params };
      if (codeMode) delete params.command;
      const result = await tracekit("tool.execute.before", { ...fields, tool_input: params });
      if (result.code !== 0) {   // blocked (2), or the hook could not decide the call: it doesn't run
        return { block: true, blockReason: result.message || "Blocked by Tracekit: the hook could not decide this call" };
      }
    }, { timeoutMs: KILL_MS });
    api.on("after_tool_call", async (event, ctx) => {   // observes only; a result is optional, so none is not success
      const result = await tracekit("tool.execute.after", {
        ...context(event, ctx),
        tool_input: event.params, tool_response: event.result, error: event.error,
      });
      if (result.code !== 0) console.error(result.message);
    });
  },
};
"""
OPENCLAW_SIBLINGS = ("openclaw.plugin.json", "package.json")


def _openclaw_plugin(python, v2):
    """OpenClaw's plugin index.js: before_tool_call spawns the hook without blocking the Gateway and returns
    {block: true, blockReason} unless it exits 0, and blocks on any error or after 600 s (OpenClaw runs this handler
    fail-closed). The hook runs as install._hook_command does (python, or this interpreter)."""
    from .install import _dev_hook_argv
    module = V2_MODULE if v2 else "tracekit.agent_hooks"
    commands = {ev: [python, "-I", "-m", module, "openclaw", ev] if python else
                _dev_hook_argv(module, "entry", ("openclaw", ev)) for ev in ("tool.execute.before", "tool.execute.after")}
    from .integrations.claude_code import APPROVAL_WAIT_S
    return OPENCLAW_PLUGIN.replace("__WAIT__", str(APPROVAL_WAIT_S)).replace(
        "__MARKER__", _plugin_marker("openclaw")).replace("__COMMANDS__",
                                                                                      json.dumps(commands))


def _openclaw_files(main, python, v2):
    manifest = {"id": "tracekit", "name": "Tracekit",
                "description": "Tracekit hooks: policy gates and signed records for OpenClaw tool calls.",
                "configSchema": {"type": "object", "additionalProperties": False, "properties": {}},
                "activation": {"onStartup": True, "onCapabilities": ["hook"]}}
    package = {"name": "openclaw-plugin-tracekit", "version": __version__, "type": "module", "private": True,
               "openclaw": {"extensions": ["./" + main], "compat": {"pluginApi": ">=2026.5.17"}}}
    return {main: _openclaw_plugin(python, v2), "openclaw.plugin.json": json.dumps(manifest, indent=2) + "\n",
            "package.json": json.dumps(package, indent=2) + "\n"}


def _install_openclaw(path, uninstall=False, v2=False, python=None):
    """Write (or remove) Tracekit's OpenClaw plugin folder: `path` (index.js, which carries the marker), its manifest
    and package.json. A folder whose index.js isn't Tracekit's, or that holds a manifest without one, is left alone.
    Init prints the commands to refresh OpenClaw's registry and enable the plugin."""
    from .deploy import files
    from .install import SettingsError
    path = os.path.abspath(path)
    folder, main = os.path.split(path)
    if uninstall and not os.path.lexists(path):   # nothing to remove: no directory made for it either
        return path
    try:
        os.makedirs(folder, exist_ok=True)
        d = files.open_dir(folder)
        try:
            raw = files.read(d, main)
            try:
                text = raw.decode("utf-8") if raw is not None else ""
            except UnicodeDecodeError as e:
                raise SettingsError(f"{path} is not UTF-8; Tracekit did not change it.") from e
            if raw is not None and _plugin_marker("openclaw") not in text or raw is None and any(
                    files.read(d, n) is not None for n in OPENCLAW_SIBLINGS):
                raise SettingsError(f"{folder} holds an OpenClaw plugin that is not Tracekit's; Tracekit did not "
                                    "change it.")
            old = _version(text)
            wanted = {} if uninstall else {n: t.encode("utf-8") for n, t in _openclaw_files(main, python, v2).items()}
            for name, data in wanted.items():
                current = files.read(d, name)
                if current not in (None, data):
                    files.backup(d, name, current)
                if current != data:
                    files.write(d, name, data, 0o600)
            if uninstall:
                for name in (main, *OPENCLAW_SIBLINGS):
                    if files.read(d, name) is not None:
                        os.unlink(name if isinstance(d, int) else os.path.join(folder, name),
                                  **({"dir_fd": d} if isinstance(d, int) else {}))
        finally:
            files.close(d)
        if uninstall:
            with contextlib.suppress(OSError):   # only if nothing else is in it
                os.rmdir(folder)
    except (files.UnsafePath, OSError) as e:
        raise SettingsError(f"{path}: {e}") from e
    _said(path, {old} - {None}, uninstall, v2)
    if not uninstall:
        print("OpenClaw: stop the Gateway, then run:\n"
              "  openclaw plugins registry --refresh\n"
              "  openclaw plugins enable tracekit\n"
              "Restart the Gateway and run tracekit doctor.")
    return path


GPTME_MARKER = "# Installed by Tracekit; tracekit uninstall --agent gptme removes this file."
GPTME_HOOK = "bridge.py"


def _gptme_hook_path(config):
    return os.path.join(os.path.dirname(config), "plugins", "tracekit", "hooks", GPTME_HOOK)


def _gptme_plugin(python, v2):
    from .install import _dev_hook_argv
    module = V2_MODULE if v2 else "tracekit.agent_hooks"
    argv = [python, "-I", "-m", module, "gptme"] if python else _dev_hook_argv(module, "entry", ("gptme",))
    with open(os.path.join(os.path.dirname(__file__), "_gptme_plugin.py"), encoding="utf-8") as f:
        source = f.read()
    return GPTME_MARKER + "\n" + source.replace("COMMAND = ()", "COMMAND = " + json.dumps(argv), 1).replace(
        "V2 = False", f"V2 = {v2}", 1)


def _gptme_config(directory, path):
    from .deploy import files
    from .install import SettingsError
    name = os.path.basename(path)
    raw = files.read(directory, name)
    text = raw.decode("utf-8") if raw is not None else ""
    standard = "~/.config/gptme/plugins"
    paths = f'paths = ["{standard}"]'
    enabled_hint = None
    try:
        from . import tomlsafe as tomllib
    except ImportError:
        # lean: on Python 3.9/3.10 detect the table by its header or key; use a TOML parser if older interpreters
        # need to read more elaborate plugin config.
        has_plugins = bool(re.search(r'(?m)^\s*(?:\[+\s*["\']?plugins\b|["\']?plugins["\']?\s*[.=])', text))
        configured = any(line.strip() == paths for line in text.splitlines())
        top, *tables = re.split(r"(?m)^[ \t]*(?=\[)", text)
        table = next((section for section in tables
                      if re.match(r'''\[[ \t]*(?:plugins|"plugins"|'plugins')[ \t]*\][ \t]*(?:#[^\n]*)?\r?\n''',
                                  section)), "")
        key = r'''(?:enabled|"enabled"|'enabled')[ \t]*='''
        if re.search(r"(?m)^[ \t]*" + key, table) or re.search(
                r'''(?m)^[ \t]*(?:plugins|"plugins"|'plugins')[ \t]*\.[ \t]*''' + key, top):
            enabled_hint = 'If [plugins].enabled is nonempty, include "tracekit" in the list.'
    else:
        try:
            config = tomllib.loads(text)
        except ValueError as e:
            raise SettingsError(f"{path} is not valid TOML; Tracekit did not change it: {e}") from e
        has_plugins = "plugins" in config
        plugins = config.get("plugins")
        entries = plugins.get("paths", ()) if isinstance(plugins, dict) else ()
        configured = isinstance(entries, list) and any(
            isinstance(entry, str) and (entry == standard or os.path.realpath(os.path.expanduser(entry)) ==
                                        os.path.realpath(os.path.join(os.path.dirname(path), "plugins")))
            for entry in entries
        )
        if isinstance(entries, list) and all(isinstance(entry, str) for entry in entries):
            paths = "paths = " + json.dumps([*entries, standard], ensure_ascii=False)
        enabled = plugins.get("enabled") if isinstance(plugins, dict) else None
        if isinstance(enabled, list) and enabled and "tracekit" not in enabled and all(isinstance(p, str) for p in enabled):
            enabled_hint = "enabled = " + json.dumps([*enabled, "tracekit"], ensure_ascii=False)
    if has_plugins:
        # lean: print changes for existing tables; use a TOML editor if automatic merges are needed.
        if not configured:
            print(f"Add the Tracekit plugin directory to [plugins] in {path}: {paths}")
        if enabled_hint:
            print(f"Enable the Tracekit plugin in [plugins] in {path}: {enabled_hint}")
        return
    if raw is not None:
        files.backup(directory, name, raw)
    prefix = text.rstrip("\r\n") + "\n\n" if text else ""
    files.write(directory, name, (prefix + "[plugins]\n" + paths + "\n").encode("utf-8"))


def _install_gptme(path, uninstall, v2, python):
    from .deploy import files
    from .install import SettingsError
    path = os.path.abspath(path)
    plugin = os.path.dirname(os.path.dirname(_gptme_hook_path(path)))
    if uninstall and not os.path.lexists(plugin):
        return path
    marker = (GPTME_MARKER + "\n").encode("utf-8")
    removed = set()
    try:
        with contextlib.ExitStack() as stack:
            def entered(directory):
                stack.callback(files.close, directory)
                return directory

            parent = os.path.dirname(path)
            os.makedirs(parent, exist_ok=True)
            root = entered(files.open_dir(parent))
            plugins = entered(files.subdir(root, "plugins"))
            existed = os.path.lexists(plugin)
            package = entered(files.subdir(plugins, "tracekit"))
            raw = files.read(package, "__init__.py")
            if existed and (raw is None or not raw.startswith(marker)):
                raise SettingsError(f"{plugin} is not Tracekit's plugin; Tracekit did not change it.")
            hook_path = os.path.join(plugin, "hooks")
            hooks = entered(files.subdir(package, "hooks")) if not uninstall or os.path.lexists(hook_path) else None
            entries = [(package, "__init__.py", marker)]
            if hooks is not None:
                entries.extend(((hooks, "__init__.py", marker + b"from .bridge import register\n"),
                                (hooks, GPTME_HOOK, b"" if uninstall else _gptme_plugin(python, v2).encode("utf-8"))))
            for directory, name, _ in entries:
                existing = files.read(directory, name)
                if existing is not None and not existing.startswith(marker):
                    raise SettingsError(f"{plugin}/{name} is not Tracekit's plugin; Tracekit did not change it.")
                if name == GPTME_HOOK and existing:
                    version = _version(existing.decode("utf-8", "replace"))
                    if version:
                        removed.add(version)
            if uninstall:
                for directory, name, _ in reversed(entries[1:]):
                    with contextlib.suppress(FileNotFoundError):
                        files.remove(directory, name)
                if hooks is not None:
                    with contextlib.suppress(OSError):
                        os.rmdir(hook_path)
                # Keep ownership if gptme left bytecode or the user added files to the package.
                if os.listdir(plugin) == ["__init__.py"]:
                    files.remove(package, "__init__.py")
            else:
                for directory, name, contents in entries:
                    if files.read(directory, name) != contents:
                        files.write(directory, name, contents)
                _gptme_config(root, path)
    except (OSError, UnicodeDecodeError) as e:
        raise SettingsError(f"{path}: {e}") from e
    if uninstall:
        for directory in (os.path.join(plugin, "hooks"), plugin):
            with contextlib.suppress(OSError):
                os.rmdir(directory)
    _said(path, removed, uninstall, v2)
    return path


JCODE_BEGIN = "# >>> Tracekit's jcode hooks: tracekit uninstall --agent jcode removes this table"
JCODE_END = "# <<< Tracekit's jcode hooks"
JCODE_TABLE = re.compile(r"(?m)^" + re.escape(JCODE_BEGIN) + r"\r?\n(?:.*\r?\n)*?" + re.escape(JCODE_END) + r"(?:\r?\n|\Z)")
# a [hooks] table jcode re-saved: its header, the start of the next table, and one `key = value` entry of its body
JCODE_HOOKS = re.compile(r'^[ \t]*\[[ \t]*["\']?hooks["\']?[ \t]*\][ \t]*(?:#.*)?\r?\n?$')
JCODE_TABLE_HEADER = re.compile(r'^[ \t]*\[(?!!)')
JCODE_ENTRY = re.compile(r'[ \t]*([A-Za-z0-9_-]+|"[^"\r\n]*"|\'[^\'\r\n]*\')[ \t]*=[ \t]*')
# jcode lets a call run when its gate times out (pre_tool_timeout_ms, 5 s by default): set above the hook's own wait for
# an approval (claude_code.APPROVAL_WAIT_S). One setting for every gate
JCODE_TIMEOUT_MS = 600_000


def _jcode_hooks(v2, python):
    """Tracekit's [hooks] table for jcode, as {key: value}: the gate and each observer, then the gate's timeout."""
    return {**{key: _command("jcode", ev, v2, python) for key, ev in JCODE_EVENTS.items()},
            "pre_tool_timeout_ms": JCODE_TIMEOUT_MS}


def _jcode_lines(hooks):
    """{key: value} as TOML lines (a JSON string is a TOML basic string)."""
    return [f"{k} = {json.dumps(v)}" for k, v in hooks.items()]


def _jcode_has_hooks(text, path):
    """Whether jcode's config.toml `text` has a hooks table already (a [hooks] header, or a hooks key)."""
    from .install import SettingsError
    try:
        from . import tomlsafe as tomllib
    except ImportError:
        # lean: on Python 3.9/3.10 the table is found by its header or a dotted key; a TOML parser reads the rest
        return bool(re.search(r'''(?m)^\s*(?:\[\s*["']?hooks["']?\s*[\].]|["']?hooks["']?\s*[.=])''', text))
    try:
        return "hooks" in tomllib.loads(text)
    except ValueError as e:
        raise SettingsError(f"{path} is not valid TOML; Tracekit did not change it: {e}") from e


def _jcode_unmarked_commands():
    """{hook key: the commands init writes under it}, for both hook versions and both modes: what a config.toml jcode
    re-saved holds of Tracekit's, its markers gone (Config::save drops every comment)."""
    from .install import OPT_PYTHON
    out = {}
    for v2 in (True, False):
        for python in (None, OPT_PYTHON):
            for key, command in _jcode_hooks(v2, python).items():
                if key != "pre_tool_timeout_ms":
                    out.setdefault(key, set()).add(command)
    return out


def _jcode_entries(lines, i, end):
    """Each `key = value` entry of a [hooks] table body (`lines[i:end]`), as (key, its first line's index, the index
    after its last line, its value): an entry runs to the line that completes its value, an array or a multi-line
    string over several. None when a line of the body is not part of an entry."""
    from . import tomlsafe as tomllib
    entries = []
    while i < end:
        if not lines[i].strip() or lines[i].lstrip().startswith("#"):
            i += 1
            continue
        m = JCODE_ENTRY.match(lines[i])
        if not m:
            return None
        key, start, raw, value = m.group(1), i, lines[i][m.end():], None
        for j in range(i, end):
            if j > i:
                raw += lines[j]
            try:
                key, value = next(iter(tomllib.loads(f"{key} = {raw}").items()))
            except (ValueError, StopIteration):
                value = None
            if value is not None:
                break
        if value is None:
            return None
        entries.append((key, start, j + 1, value))
        i = j + 1
    return entries


def _jcode_line_value(line):
    """The one value `line` of a [hooks] array sets, else None: several items on it, the array's own brackets and a
    comment line are not one item."""
    from . import tomlsafe as tomllib
    text = line.strip()
    if text.endswith(","):
        text = text[:-1].rstrip()
    try:
        return next(iter(tomllib.loads("v = " + text).values()))
    except (ValueError, StopIteration):
        return None


def _jcode_taking(key, value, ours):
    """The commands among `value` (a command, or a list of them) under the hook `key` that init writes itself."""
    if key == "pre_tool_timeout_ms":
        return [value] if value == JCODE_TIMEOUT_MS else []
    items = value if isinstance(value, list) else [value]
    return [item for item in items if isinstance(item, str) and item in ours.get(key, ())]


def _jcode_strip_unmarked(text):
    """`text`, jcode's config.toml whose [hooks] table init wrote and jcode re-saved without the markers, with the
    entries init writes taken out: (the text, the commands taken out), or None when one of them is not a whole line of
    its own, when the table is written another way, or when there is no TOML parser to check the result (Python 3.9
    and 3.10): the caller then prints the lines to remove by hand. What comes out is checked with tomllib: it parses,
    every other setting is unchanged, and its [hooks] is the original's minus Tracekit's entries."""
    try:
        from . import tomlsafe as tomllib
    except ImportError:   # lean: Python 3.9/3.10 have no TOML parser; the lines are printed to remove by hand
        return None
    try:
        before = tomllib.loads(text)
    except ValueError:
        return None
    lines = text.splitlines(keepends=True)
    header = next((i for i, line in enumerate(lines) if JCODE_HOOKS.match(line)), None)
    if header is None or not isinstance(before.get("hooks"), dict):
        return None
    end = next((i for i in range(header + 1, len(lines)) if JCODE_TABLE_HEADER.match(lines[i])), len(lines))
    entries = _jcode_entries(lines, header + 1, end)
    if entries is None:
        return None
    ours, take, gone, left = _jcode_unmarked_commands(), set(), [], {}
    for key, start, last, value in entries:
        taking = _jcode_taking(key, value, ours)
        if taking and len(taking) == len(value if isinstance(value, list) else [value]):
            take.update(range(start, last))   # the whole entry is Tracekit's
            gone.extend(taking)
            continue
        if taking:   # some items of a list: each has to be a line of its own to come out whole
            item_lines = [i for i in range(start, last) if _jcode_line_value(lines[i]) in taking]
            if len(item_lines) != len(taking):
                return None
            take.update(item_lines)
            gone.extend(taking)
        left[key] = value if not taking else [item for item in value if item not in taking]
    if not gone:
        return None
    if not left and not any(lines[i].strip() and not lines[i].lstrip().startswith("#")
                            for i in range(header + 1, end) if i not in take):
        take.add(header)   # nothing is left in the table: its header goes too
    new = "".join(line for i, line in enumerate(lines) if i not in take)
    expected = {**before, "hooks": left} if left else {k: v for k, v in before.items() if k != "hooks"}
    try:
        if tomllib.loads(new) != expected:
            return None
    except ValueError:
        return None
    return new, gone


def _install_jcode(path, uninstall=False, v2=False, python=None):
    """Tracekit's [hooks] table in jcode's config.toml `path`, between its markers: appended, after a backup, when the
    file has no hooks table, else the lines to add are printed and nothing changes (init's own table is replaced);
    uninstall removes only Tracekit's table, and the entries of a table jcode re-saved without the markers when they
    are exactly commands init writes (_jcode_strip_unmarked). jcode re-reads the table on a config reload. -> the
    file's path."""
    from .deploy import files
    from .install import SettingsError
    path, name = os.path.abspath(path), os.path.basename(path)
    if uninstall and not os.path.exists(path):
        return path
    hooks, removed = _jcode_hooks(v2, python), set()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        d = files.open_dir(os.path.dirname(path))
        try:
            raw = files.read(d, name)
            before = "" if raw is None else raw.decode("utf-8")
            text = before
            ours, stripped = JCODE_TABLE.search(text), None
            if not ours and any(_version(line) for line in text.splitlines()):   # jcode re-saved it: no markers
                stripped = _jcode_strip_unmarked(text)
                if stripped is None:
                    unmarked = [line for line in text.splitlines() if _version(line)]
                    print(f"{path} has unmarked Tracekit hook commands (jcode's config save removes comments); "
                          "Tracekit did not change it. Remove these Tracekit commands from [hooks] by hand, "
                          "keeping other commands and timeout settings" + (" before running init again" if not uninstall else "")
                          + ":\n  " + "\n  ".join(unmarked))
                    return path
                text, gone = stripped
                removed = {_version(c) for c in gone} - {None}
            if ours:
                removed = {_version(c) for c in re.findall(r'(?m)^\w+ = (".*")$', ours.group())} - {None}
                text = text[:ours.start()] + text[ours.end():]
            said = None
            if uninstall:
                new = text.rstrip("\r\n") + "\n" if text.strip() else ""
            elif _jcode_has_hooks(text, path):
                # lean: an existing table is left to the person; merge into it with a TOML editor if init must
                said = (f"{path} has a hooks table already; Tracekit did not change it" if stripped is None else
                        f"{path} has a hooks table already; Tracekit took its own earlier, unmarked commands out of "
                        "it (jcode's config save removes the markers) and added none") + (
                    ". Add these lines to it, with Tracekit's command last in pre_tool (a gate after it can rewrite "
                    "the call it decided; make pre_tool a list to keep yours):\n  "
                    + "\n  ".join(_jcode_lines(hooks)) + "\n"
                    "pre_tool_timeout_ms is the timeout of every jcode gate, not only Tracekit's.")
                new = text
            else:
                new = (text.rstrip("\r\n") + "\n\n" if text.strip() else "") + "\n".join(
                    [JCODE_BEGIN, "[hooks]", *_jcode_lines(hooks), JCODE_END]) + "\n"
                _check_jcode_toml(new, path, hooks)
            if new != before:
                mode = os.stat(path).st_mode & 0o777 if raw is not None else 0o600
                if raw is not None:
                    files.backup(d, name, raw)
                files.write(d, name, new.encode("utf-8"), mode)
        finally:
            files.close(d)
    except files.UnsafePath as e:
        raise SettingsError(f"{path}: {e}; Tracekit did not change it.") from e
    except (OSError, UnicodeDecodeError) as e:
        raise SettingsError(f"{path} can't be read ({e}); Tracekit did not change it.") from e
    if said:
        print(said)
        return path
    if not uninstall and not ours:
        print(f"pre_tool_timeout_ms = {JCODE_TIMEOUT_MS} set in {path}: jcode lets a call run when a gate times out, "
              "and the setting is the timeout of every jcode gate, not only Tracekit's")
    _said(path, removed, uninstall, v2)
    return path


def jcode_config(path):
    """The parsed config.toml of jcode at `path` (OSError when it can't be read, ValueError when it isn't TOML).
    Without a TOML parser (Python 3.9/3.10) only Tracekit's own table is read, as init writes it."""
    with open(path, "rb") as f:
        text = f.read().decode("utf-8")
    try:
        from . import tomlsafe as tomllib
    except ImportError:
        from .install import agent_loads
        ours = JCODE_TABLE.search(text)
        lines = ours.group().splitlines()[2:-1] if ours else []
        return {"hooks": {k: agent_loads(v) for k, _, v in (line.partition(" = ") for line in lines)}} if ours else {}
    return tomllib.loads(text)


def _check_jcode_toml(text, path, hooks):
    """SettingsError unless `text`, config.toml with Tracekit's table appended, parses with that table as its hooks
    (a file that ends inside a multi-line string or array would swallow it)."""
    from .install import SettingsError
    try:
        from . import tomlsafe as tomllib
    except ImportError:   # lean: Python 3.9/3.10 have no TOML parser; the append is unchecked there
        return
    try:
        ok = tomllib.loads(text).get("hooks") == hooks
    except ValueError:
        ok = False
    if not ok:
        raise SettingsError(f"{path} is TOML Tracekit can't add its [hooks] table to safely; Tracekit did not change "
                            "it. Add the table yourself:\n  " + "\n  ".join(["[hooks]", *_jcode_lines(hooks)]))


def _read(path):
    """(the JSON object in the hook config `path`, its text), or ({}, None) when there is no file."""
    from .install import SettingsError, agent_loads
    if not os.path.exists(path):
        return {}, None
    try:
        with open(path, encoding="utf-8") as f:
            txt = f.read()
        s = agent_loads(txt) if txt.strip() else {}
    except (OSError, ValueError) as e:
        raise SettingsError(f"{path} is not valid JSON ({e}); Tracekit did not change it.") from e
    if not isinstance(s, dict):
        raise SettingsError(f"{path} must contain a JSON object; Tracekit did not change it.")
    return s, txt


def _command(harness, ev, v2, python):
    """The command of Tracekit's hook for `ev` (python: see install._hook_command). The v2 hook names its event, so it
    can block a pre-tool payload it cannot read; agy's, Copilot's and Kiro's v1 hooks name it too (agy's and Copilot's
    payloads name none: without it a v1 hook reads no event from the payload, and lets the call run undecided)."""
    from .install import _dev_hook_argv, _hook_command
    if harness == "jcode" and os.name == "nt":
        module = V2_MODULE if v2 else "tracekit.agent_hooks"
        args = (harness, ev) if v2 else (harness,)
        argv = [python, "-I", "-m", module, *args] if python else _dev_hook_argv(module, "entry", args)
        # jcode's parser consumes backslashes even inside double quotes; shlex's single-quote form preserves them.
        return shlex.join(argv)
    c = _hook_command(V2_MODULE if v2 else "tracekit.agent_hooks", "entry",
                      (harness, ev) if v2 or harness in ("antigravity", "copilot", "kiro") else (harness,), python,
                      ev in PRE, harness == "antigravity")
    # Kiro CLI runs a Windows hook under cmd.exe and the call on any exit but 2: a v2 PreToolUse hook that can't run
    # (Tracekit uninstalled, a moved venv: 1 or 9009) exits 2, as install._blocking makes it elsewhere; 0 and 2 (the
    # hook's own answers) pass as they are. cmd.exe reads `if errorlevel N` (N or more) when it runs, not as it parses
    if os.name == "nt" and harness == "kiro" and v2 and ev in PRE and not python:
        why = "echo tracekit: the hook could not run; call blocked ^(fail-closed^) 1>&2"
        return c + f" || ((if errorlevel 3 ({why}) else if not errorlevel 2 ({why})) & exit 2)"
    # on Windows, Codex and Gemini CLI run a hook's command under PowerShell (Codex under cmd.exe when PowerShell
    # isn't found or the session has no single local environment), and Qwen Code under the PowerShell its hook's
    # "shell" names (install). PowerShell runs a quoted program path only through its call operator, which cmd.exe
    # can't parse: an interpreter path that needs no quotes goes bare, which both run
    # assume Droid runs hooks under cmd.exe; Kiro CLI does (3.3.0). goose (sh -c), Crush and CodeBuddy Code (Git Bash
    # where it finds one, as Claude Code) keep _hook_command's form, and so does OpenHands (subprocess.run(shell=True):
    # cmd.exe). Devin doesn't document its Windows shell: a path that needs quotes keeps cmd.exe's form, and one that
    # doesn't goes bare, which both run
    # jcode parses a hook's command shell-style and runs it directly, with no shell, on Windows too
    if os.name != "nt" or harness in ("cursor", "droid", "goose", "crush", "openhands", "codebuddy", "jcode", "kiro"):
        return c
    m = re.match(r'"([A-Za-z0-9_.:\\-]+)"', c)   # cmd.exe ends a program word at /
    c = m.group(1) + c[m.end():] if m else c if harness == "devin" else f"& {c}"
    # Windows PowerShell hands a native exit 2 back as 1, and Qwen Code blocks a call only at 2; a PreToolUse hook whose
    # Python didn't run or failed exits 2 ($LASTEXITCODE isn't enough: the profile Qwen Code doesn't skip may set it)
    if harness != "qwen":
        return c
    return c + ("; if ($?) { exit $LASTEXITCODE } else { exit 2 }" if ev in PRE else "; exit $LASTEXITCODE")


def _merge(hooks, path, events, entry, uninstall, flat=False):
    """Take Tracekit's hooks, v1 and v2, out of each event's list in `hooks` (the event map of the config at `path`),
    keeping a person's, then add entry(ev) unless uninstalling or it is None; an event left with none is dropped. flat:
    each list holds hooks ({command, ...}), not groups of them ({hooks: [...]}). -> the versions taken out."""
    from .install import SettingsError
    removed = set()
    for ev in events:
        lst = hooks.get(ev, [])
        if not isinstance(lst, list):
            raise SettingsError(f"hooks.{ev} in {path} must be a list; Tracekit did not change it.")
        kept = []
        for h in lst:
            cmds = ([h.get("command")] if flat else [x.get("command") for x in h.get("hooks") or ()
                                                     if isinstance(x, dict)]) if isinstance(h, dict) else []
            ours = {_version(c) for c in cmds} - {None}
            removed |= ours
            if not ours:
                kept.append(h)
        new = None if uninstall else entry(ev)
        if new is not None:
            kept.append(new)
        if kept:
            hooks[ev] = kept
        else:
            hooks.pop(ev, None)
    return removed


def _said(path, removed, uninstall, v2):
    """Say which of Tracekit's hooks in `path` (`removed`: the versions taken out) init replaced or uninstall
    removed."""
    new = "v2" if v2 else "v1"
    old = " and ".join(sorted(removed if uninstall else removed - {new}))
    if old:
        print(f"Tracekit {old} hooks removed from {path}" if uninstall else
              f"Tracekit {old} hooks replaced by {new} hooks in {path}")


GOOSE_PLUGIN = {"name": "tracekit", "version": __version__,
                "description": "Tracekit hooks: policy gates and signed records for goose tool calls."}
GOOSE_EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure")


def _install_goose(path, uninstall=False, v2=False, python=None):
    """Install one owned goose plugin without overwriting a plugin that is not Tracekit's. goose runs a rule with no
    matcher for every tool (a bare "*" matcher is an invalid regex goose silently skips), its timeout is in seconds,
    and only a PreToolUse action carries on_failure: block."""
    from .install import SettingsError, _atomic_write_json, _backup_changed, agent_loads
    path = os.path.abspath(path)
    plugin_dir = os.path.dirname(os.path.dirname(path))   # <plugin>/hooks/hooks.json
    manifest = os.path.join(plugin_dir, "plugin.json")
    if uninstall and not os.path.lexists(path) and not os.path.lexists(manifest):   # nothing made for it either
        return path
    if os.path.exists(manifest):   # collision first, before changing anything
        try:
            with open(manifest, encoding="utf-8") as f:
                owned = agent_loads(f.read())
        except (OSError, ValueError) as e:
            raise SettingsError(f"{manifest} is not valid JSON ({e}); Tracekit did not change it.") from e
        if not isinstance(owned, dict) or owned.get("name") != "tracekit":
            raise SettingsError(f"{manifest} is not Tracekit's plugin; Tracekit did not change it.")
    s, txt = _read(path)
    hooks = s.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise SettingsError(f"'hooks' in {path} must be an object; Tracekit did not change it.")

    def entry(ev):
        action = {"type": "command", "command": _command("goose", ev, v2, python),
                  "timeout": 600 if ev == "PreToolUse" else 30}
        if ev == "PreToolUse":   # a hook that can't run blocks the call; other events ignore on_failure
            action["on_failure"] = "block"
        return {"hooks": [action]}   # no matcher: goose matches every tool of the event
    removed = _merge(hooks, path, GOOSE_EVENTS, entry, uninstall)
    if not hooks:
        s.pop("hooks")
    changed = _backup_changed(path, txt, s)
    if uninstall and not s:
        # the only content was Tracekit's hooks: remove the plugin's files, not other content (a file with other
        # keys falls through to the write below, and its manifest stays)
        if os.path.lexists(path):
            os.unlink(path)
        if os.path.exists(manifest):   # validated above as Tracekit's, when present
            os.unlink(manifest)
        _said(path, removed, uninstall, v2)
        return path
    if not uninstall:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if not os.path.exists(manifest):
            _atomic_write_json(manifest, GOOSE_PLUGIN)
    if changed:
        _atomic_write_json(path, s)
    _said(path, removed, uninstall, v2)
    return path


CRUSH_EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure", "SessionStart", "SessionEnd", "TurnEnd")


def kiro_version():
    """The installed Kiro CLI's version (`kiro-cli --version` prints "kiro-cli 3.3.0") as a tuple, else None."""
    import subprocess
    try:
        out = subprocess.run(["kiro-cli", "--version"], capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", out or "")
    return tuple(map(int, m.groups())) if m else None


def _install_kiro(path, uninstall=False, v2=False, python=None):
    """Tracekit's own Kiro hook file: {"version": "v1", "hooks": [...]}, one hook per event named tracekit-<event>, with
    no matcher (every tool). Uninstall removes the file; a file there that holds anything but Tracekit's hooks (a hook
    whose command isn't Tracekit's, whatever its name) is left as it is. A Kiro CLI before 3.0 reads no .kiro/hooks
    file, so init refuses it, user-level or --project."""
    from .install import SettingsError, _atomic_write_json, _backup_changed
    path = os.path.abspath(path)
    if uninstall and not os.path.exists(path):
        return path
    s, txt = _read(path)
    hooks = s.get("hooks", [])

    def ours(h):
        return isinstance(h, dict) and isinstance(h.get("action"), dict) and \
            _version(h["action"].get("command")) is not None
    if txt is not None and not (set(s) <= {"version", "hooks"} and isinstance(hooks, list) and all(map(ours, hooks))):
        raise SettingsError(f"{path} holds more than Tracekit's hooks; Tracekit did not change it.")
    removed = {_version(h["action"].get("command")) for h in hooks} - {None}
    version = None if uninstall else kiro_version()
    if version and version < (3,):
        raise SettingsError(KIRO_OLD.format(".".join(map(str, version))) + "; Tracekit did not change " + path + ".")
    if uninstall:
        _backup_changed(path, txt, None)
        os.unlink(path)
    else:
        # seconds: 600 leaves a person time to approve a held call (Kiro's default is 60, and it runs a call whose
        # hook times out)
        new = {"version": "v1", "hooks": [{"name": "tracekit-" + ev, "trigger": ev, "action": {
            "type": "command", "command": _command("kiro", ev, v2, python)}, "timeout": 600 if ev in PRE else 30}
            for ev in KIRO_EVENTS]}
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if _backup_changed(path, txt, new):
            _atomic_write_json(path, new)
    _said(path, removed, uninstall, v2)
    return path


def _install_crush(path, uninstall=False, v2=False, python=None):
    """Install Tracekit's hooks in Crush's JSON config. Each event is a flat list of
    {name, command, timeout} entries (no nested `hooks` array), and no matcher: it matches every tool, and Crush
    rejects a matcher on an event that carries no tool name. A person's hooks are kept."""
    from .install import SettingsError, _atomic_write_json, _backup_changed
    path = os.path.abspath(path)
    if uninstall and not os.path.exists(path):
        return path
    if not uninstall:
        os.makedirs(os.path.dirname(path), exist_ok=True)
    s, txt = _read(path)
    hooks = s.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise SettingsError(f"'hooks' in {path} must be an object; Tracekit did not change it.")
    # seconds; 600 leaves a person time to approve a held call (Crush's default is 30)
    def entry(ev):
        if v2 or ev != "TurnEnd":   # the v1 hook records no model text
            return {"name": "tracekit", "command": _command("crush", ev, v2, python),
                    "timeout": 600 if ev == "PreToolUse" else 30}
    removed = _merge(hooks, path, CRUSH_EVENTS, entry, uninstall, flat=True)
    if not hooks:
        s.pop("hooks")
    if _backup_changed(path, txt, s):
        _atomic_write_json(path, s)
    _said(path, removed, uninstall, v2)
    return path


CLINE_WAIT_S = 20   # most a Cline hook waits for an approval: the extension runs a call whose hook takes over 30 s
CLINE_BUDGET_S = 25   # most a Cline hook runs (connecting, deciding, waiting) before it answers by itself, Python's
# start-up aside: each signer call may take up to the client's 30 s


class ClineAnswer:
    """A Cline hook process's stdout (the hook's answer goes through its write), bounded in time: CLINE_BUDGET_S after it
    is made, a hook that hasn't begun its answer answers as one that can't decide does (a cancel for a tool call, else
    nothing to record), and the process exits either way. For the hook's own process only (entry)."""

    def __init__(self, event):
        self.out, self.lock, self.mine = sys.stdout, threading.Lock(), False
        timer = threading.Timer(CLINE_BUDGET_S, self._late, (event in PRE if event else True,))
        timer.daemon = True
        timer.start()

    def write(self, s):
        if not self.mine:
            self.lock.acquire()   # held by _late only while it answers and exits
            self.mine = True
        return self.out.write(s)

    def flush(self):
        self.out.flush()

    def _late(self, pre):
        if self.lock.acquire(blocking=False):
            self.out.write(json.dumps({"cancel": True, "errorMessage": (
                f"Blocked by Tracekit: its hook didn't answer within {CLINE_BUDGET_S:g} s (the signer is slow or "
                "stalled), and Cline runs a call whose hook answers late, so nothing ran.")} if pre else {}) + "\n")
            self.out.flush()
        os._exit(0)


def _cline_hook(argv, ev):
    """Tracekit's hook file for Cline's `ev`, a script that runs argv: a POSIX shell script, or PowerShell on Windows.
    Cline runs a call whose hook fails, prints nothing or doesn't answer in time (the CLI 120 s, the extension 30 s),
    so the script answers a cancel when the hook printed nothing (ClineAnswer and cline_cap_wait keep the hook under
    them)."""
    fallback = json.dumps({"cancel": True, "errorMessage": "Blocked by Tracekit: its hook could not run, so the call "
                           "can't be decided"} if ev in PRE else {})
    if os.name == "nt":
        cmd = " ".join("'" + a.replace("'", "''") + "'" for a in argv)
        return f'''# {_plugin_marker("cline")[3:]}
$OutputEncoding = [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$out = ([Console]::In.ReadToEnd() | & {cmd}) -join "`n"
if ($out) {{ $out }} else {{ '{fallback.replace("'", "''")}' }}
'''
    return f'''#!/bin/sh
# {_plugin_marker("cline")[3:]}
out=$({shlex.join(argv)})
if [ -n "$out" ]; then printf '%s\\n' "$out"; else printf '%s\\n' {shlex.quote(fallback)}; fi
'''


def cline_cap_wait():
    """$TRACEKIT_APPROVAL_WAIT at most CLINE_WAIT_S, as the v2 hook reads it (float(): 1e3, 1_000 and inf too), so a held
    call's hook answers before Cline's timeout runs the call."""
    with contextlib.suppress(ValueError):
        if float(os.environ.get("TRACEKIT_APPROVAL_WAIT") or 0) > CLINE_WAIT_S:
            os.environ["TRACEKIT_APPROVAL_WAIT"] = str(CLINE_WAIT_S)


def cline_argv(text):
    """The argv a Cline hook file `text` (_cline_hook's) runs, else None."""
    m = re.search(r"^out=\$\((.*)\)$", text, re.M)
    if m:
        return shlex.split(m.group(1))
    # one space between the quoted arguments, as _cline_hook writes them: a quote then ends an argument or doubles one
    m = re.search(r"\| & ('(?:[^']|'')*'(?: '(?:[^']|'')*')*)\) -join", text)
    return [a.replace("''", "'") for a in re.findall(r"'((?:[^']|'')*)'(?: |$)", m.group(1))] if m else None


def cline_documents(home=None):
    """The Documents folder Cline's VS Code extension reads Cline/Hooks in (documents-path.ts): Windows' own (OneDrive
    may have moved it), on Linux `xdg-user-dir DOCUMENTS` (the home folder itself when none is set up), else
    ~/Documents, the one Cline's CLI always reads. home: another user's home (system init writes the agent user's hooks
    as that user, with root's HOME), read with that HOME; never as root, since xdg-user-dir sources its user-dirs.dirs."""
    docs = os.path.join(home or os.path.expanduser("~"), "Documents")
    with contextlib.suppress(Exception):
        if os.name == "nt" and not home:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
                return os.path.expandvars(winreg.QueryValueEx(k, "Personal")[0]) or docs
        if sys.platform.startswith("linux") and not (home and os.geteuid() == 0):
            import subprocess
            env = home and {**{k: v for k, v in os.environ.items() if k != "XDG_CONFIG_HOME"}, "HOME": home}
            out = subprocess.run(["xdg-user-dir", "DOCUMENTS"], capture_output=True, text=True, timeout=5,
                                 env=env or None).stdout
            return out.strip() or docs
    return docs


def cline_dirs(home=None, cwd=None):
    """Every directory Cline's CLI or VS Code extension runs hooks from (paths.ts, disk.ts): the user's
    ~/Documents/Cline/Hooks (the extension's Documents: cline_documents) and $CLINE_DIR/hooks (else ~/.cline/hooks), a
    workspace's .cline/hooks and .clinerules/hooks. Each runs every hook in it, so a second copy of Tracekit's records
    each call twice."""
    home, cwd = home or os.path.expanduser("~"), cwd or os.getcwd()
    return list(dict.fromkeys([os.path.join(home, "Documents", "Cline", "Hooks"),
                               *([os.path.join(cline_documents(), "Cline", "Hooks")] if home == os.path.expanduser("~")
                                 else []),
                               os.path.join(os.environ.get("CLINE_DIR") or os.path.join(home, ".cline"), "hooks"),
                               os.path.join(cwd, ".cline", "hooks"), os.path.join(cwd, ".clinerules", "hooks")]))


def _install_cline(path, uninstall=False, v2=False, python=None):
    """Write (or remove) Tracekit's hook file for each of CLINE_EVENTS in the directory of `path` (its PreToolUse),
    each named after its event, executable, never over a file that isn't Tracekit's: one such file and none is changed."""
    from .deploy import files
    from .install import SettingsError, _dev_hook_argv
    folder, suffix = os.path.split(os.path.abspath(path))[0], os.path.splitext(path)[1]
    if uninstall and not os.path.isdir(folder):
        return path
    module = V2_MODULE if v2 else "tracekit.agent_hooks"
    old, wrote = set(), False
    try:
        os.makedirs(folder, exist_ok=True)
        d = files.open_dir(folder)
        try:
            raws = {ev: files.read(d, ev + suffix) for ev in CLINE_EVENTS}
            for ev, raw in raws.items():   # every file is checked before any is written or removed
                text = raw.decode("utf-8", "replace") if raw is not None else ""
                if raw is not None and _plugin_marker("cline")[3:] not in text:
                    raise SettingsError(f"{os.path.join(folder, ev + suffix)} is not Tracekit's hook; Tracekit did "
                                        "not change it, nor any of its other hooks there.")
                old |= {_version(text)} - {None}
            for ev, raw in raws.items():
                name = ev + suffix
                if uninstall:
                    if raw is not None:
                        os.unlink(name if isinstance(d, int) else os.path.join(folder, name),
                                  **({"dir_fd": d} if isinstance(d, int) else {}))
                    continue
                argv = [python, "-I", "-m", module, "cline", ev] if python else \
                    _dev_hook_argv(module, "entry", ("cline", ev))
                hook = _cline_hook(argv, ev).encode("utf-8")
                if raw != hook:   # Tracekit's own file: no backup, which the CLI would run as a hook too
                    files.write(d, name, hook, 0o700)
                    wrote = True
        finally:
            files.close(d)
    except (files.UnsafePath, OSError) as e:
        raise SettingsError(f"{folder}: {e}") from e
    _said(path, old, uninstall, v2)
    home = os.path.dirname(os.path.dirname(os.path.dirname(folder)))   # a user's hooks: <home>/Documents/Cline/Hooks
    if wrote and folder == os.path.dirname(config_path("cline", home=home)):
        ext = os.path.join(cline_documents(None if home == os.path.abspath(os.path.expanduser("~")) else home),
                           "Cline", "Hooks")
        if os.path.normcase(ext) != os.path.normcase(folder):
            print(f"Cline's VS Code extension reads its hooks in {ext}, not {folder}, on this machine (where the "
                  "user's Documents folder is): for the extension, install them in each workspace with --project")
    return path


def install(harness, project=None, uninstall=False, v2=False, python=None, path=None):
    """Add (or remove) Tracekit's hooks, v1 or the v2 hook (python: see install._hook_command), in the harness's
    config file (path, or config_path), replacing those of the other version. -> the file's path."""
    from .install import SettingsError, _atomic_write_json, _backup_changed
    path = path or config_path(harness, project)
    if harness == "gptme":
        return _install_gptme(path, uninstall, v2, python)
    if harness == "jcode":
        return _install_jcode(path, uninstall, v2, python)
    if harness in PLUGIN_TOOLS or harness == "pi":
        return _install_opencode(path, uninstall, v2, python, harness)
    if harness == "goose":
        return _install_goose(path, uninstall, v2, python)
    if harness == "crush":
        return _install_crush(path, uninstall, v2, python)
    if harness == "cline":
        return _install_cline(path, uninstall, v2, python)
    if harness == "kiro":
        return _install_kiro(path, uninstall, v2, python)
    if harness == "openclaw":
        return _install_openclaw(path, uninstall, v2, python)
    if harness in ("droid", "copilot") and uninstall and not os.path.exists(path):   # nothing to remove: no file made
        if harness == "copilot" and project:
            _copilot_exclude(path, project, uninstall, False)
        return path
    if harness == "droid" and not uninstall and not os.path.exists(path):
        legacy = os.path.join(os.path.dirname(path), "hooks", "hooks.json")
        if os.path.exists(legacy):
            raise SettingsError(f"{legacy} is Droid's legacy hooks file: save once in Droid's /hooks so Droid moves it "
                                f"to {path}, then run init again. Tracekit did not change it.")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    s, txt = _read(path)
    if harness == "droid" and not uninstall and txt is None:
        # Droid reads settings hooks only while the standalone file is absent; preserve them when creating it.
        s = dict(_droid_settings_hooks(path) or {})
    # Droid's standalone hooks.json is the event map, and so is a Devin project's hooks.v1.json; Droid's settings.json
    # and Devin's config.json nest that map under `hooks`. agy's maps each hook's name to its event map: Tracekit's is
    # AGY_HOOK
    key = AGY_HOOK if harness == "antigravity" else "hooks"
    bare = harness == "droid" or harness == "devin" and os.path.basename(path) == "hooks.v1.json" or \
        harness == "openhands" and "hooks" not in s and any(k in OPENHANDS_FIELDS or k in OPENHANDS_FIELDS.values()
                                                           for k in s)   # its direct form: merged as it is written
    fields = harness == "openhands" and bare and any(k in OPENHANDS_FIELDS.values() for k in s)   # snake_case keys
    hooks = s if bare else s.setdefault(key, {})
    if not isinstance(hooks, dict):
        raise SettingsError(f"'{key}' in {path} must be an object; Tracekit did not change it.")
    if harness == "cursor":
        s.setdefault("version", 1)
        closed = v2 or H.fail_closed()   # v2: a hook that cannot run blocks, as the v2 hook does
        events = {"preToolUse": 600, "postToolUse": 30, "postToolUseFailure": 30, "beforeSubmitPrompt": 30, "sessionStart": 30,
                  "sessionEnd": 30, **dict.fromkeys(CURSOR_SAID, 30)}

        def entry(ev):
            if v2 or ev not in CURSOR_SAID:   # the v1 hook records no model text
                return {"command": _command(harness, ev, v2, python), "type": "command", "timeout": events[ev],
                        "failClosed": closed and ev in PRE}   # on another event Cursor blocks a prompt too
        removed = _merge(hooks, path, events, entry, uninstall, flat=True)
    elif harness == "copilot":
        s.setdefault("version", 1)

        def entry(ev):   # `command` and `timeout` (s), which Copilot CLI 1.0.107 reads as its `bash` and `timeoutSec`
            return {"type": "command", "command": _command(harness, ev, v2, python), "timeout": COPILOT_EVENTS[ev]}
        removed = _merge(hooks, path, COPILOT_EVENTS, entry, uninstall, flat=True)
    else:
        events = (DROID_V2_EVENTS if harness == "droid" else AGY_EVENTS if harness == "antigravity" else
                  DEVIN_EVENTS if harness == "devin" else OPENHANDS_EVENTS if harness == "openhands" else
                  ["PreToolUse", "PostToolUse", "UserPromptSubmit", "SessionStart", "SessionEnd"]
                  if harness in ("codex", "interpreter")
                  else ["PreToolUse", "PostToolUse", "PostToolUseFailure", "UserPromptSubmit", "SessionStart", "SessionEnd"]
                  if harness in ("qwen", "codebuddy") else
                  ["BeforeTool", "AfterTool", "BeforeAgent", "SessionStart", "SessionEnd"])
        tools = {"PreToolUse", "PostToolUse", "PostToolUseFailure", "BeforeTool", "AfterTool"}

        def entry(ev):
            if harness == "droid" and ev == "SubagentStop" and not v2:
                return None
            h = {"type": "command", "command": _command(harness, ev, v2, python)}
            # ms for Gemini CLI; newer Qwen Code reads seconds, but 1000 or more still as ms, so 600 s in both
            if harness in ("gemini", "qwen"):   # holds wait for approval (Qwen Code's default is 60 s)
                h.update(name="tracekit", timeout=600_000 if ev in PRE else 30_000)
                if harness == "qwen" and os.name == "nt":
                    # Qwen Code otherwise runs it under cmd.exe or Git Bash, by how it was started; Node's quoting
                    # of the command for cmd.exe leaves a quoted program path it can't run
                    h["shell"] = "powershell"
            else:
                # Open Interpreter holds SessionEnd to 3 s, and says so at each start for a longer one
                h["timeout"] = 600 if ev == "PreToolUse" else (
                    3 if harness == "interpreter" and ev == "SessionEnd" else 30)
            # Devin's matcher is a regex, which "*" isn't: a group with none matches every tool
            return {"matcher": "*", "hooks": [h]} if ev in tools and harness != "devin" else {"hooks": [h]}
        if fields:   # a file in OpenHands' own field names keeps them: Tracekit's hooks go under pre_tool_use, ...
            named = {OPENHANDS_FIELDS[ev]: ev for ev in events}
            removed = _merge(hooks, path, list(named), lambda k: entry(named[k]), uninstall)
        else:
            removed = _merge(hooks, path, events, entry, uninstall)
    if harness == "antigravity":   # Tracekit's named hook holds only its own two entries, rewritten whole: agy loads a
        # named hook with "enabled": false and never runs it
        if not uninstall:
            s[key] = {ev: hooks[ev][-1:] for ev in AGY_EVENTS}
        elif removed:
            s.pop(key)
    if not hooks and not bare:
        s.pop(key, None)
    # Devin also runs Claude Code's hooks (read_config_from.claude, on by default), so with Tracekit's Claude Code hook
    # installed it would decide each Devin call a second time (that hook blocks them: they carry no tool_use_id). A
    # project keeps the setting in .devin/config.json, beside hooks.v1.json
    devin_rc = os.path.join(os.path.dirname(path), "config.json") if bare else path
    if harness == "devin" and not uninstall:
        c, ctxt = _read(devin_rc) if bare else (s, None)
        if _devin_claude_off(c, devin_rc) and bare and _backup_changed(devin_rc, ctxt, c):
            _atomic_write_json(devin_rc, c)
    # what is left of a Droid hooks.json once Tracekit's hooks are out can be the copy of settings.json's hooks init
    # made it with: gone, Droid reads those again. Any other stays (`kept`: why), and is named
    kept, settings = None, os.path.join(os.path.dirname(path), "settings.json")
    if uninstall and harness == "droid" and s and removed:
        try:
            kept = _droid_settings_hooks(path) != s and f"the hooks left in it aren't those in {settings}"
        except SettingsError as e:   # Tracekit's hooks still go: what is left can't be told from a person's
            kept = f"{settings} can't be read ({e.__cause__})"
    changed = _backup_changed(path, txt, s)
    if uninstall and (harness == "droid" and (not s or kept is False)
                      or harness == "copilot" and set(s) <= {"version"}):   # Tracekit's own file, left with no hooks
        os.unlink(path)
    elif changed:
        _atomic_write_json(path, s)
    if uninstall and harness == "codex":   # init's reasoning summaries line goes with its hooks
        try:
            codex_reasoning(path, uninstall=True)
        except SettingsError:   # a config.toml init can't have written to
            pass
    _said(path, removed, uninstall, v2)
    if harness == "copilot" and project:
        _copilot_exclude(path, project, uninstall, changed)
    if harness == "copilot" and not uninstall:
        _copilot_claude_hooks(project)
    if kept:
        print(f"{path} kept: {kept}. Droid runs the hooks in it, and those in {settings} only once it is gone: move "
              f"any you want into {settings}, then delete it")
    if harness == "devin" and uninstall:
        with contextlib.suppress(SettingsError):   # a line of advice, never in the way of the uninstall
            rc = (_read(devin_rc)[0] if bare else s).get("read_config_from")
            if isinstance(rc, dict) and rc.get("claude") is False:
                print(f"read_config_from.claude stays false in {devin_rc}: set it to true there for Devin to read "
                      "Claude Code's hooks, rules, skills, commands and MCP servers again")
    return path


def _copilot_exclude(path, project, uninstall, changed):
    """Keep `path`, a project's Copilot hooks file (it names this machine's Python, and .github/ is usually committed),
    out of git: init adds its line to the checkout's exclude file (which its worktrees share), uninstall removes it.
    Outside a git checkout init says how."""
    import subprocess
    try:
        top, exclude = subprocess.run(["git", "-C", project, "rev-parse", "--show-toplevel", "--git-path", "info/exclude"],
                                      capture_output=True, text=True, timeout=15, check=True).stdout.splitlines()
    except (OSError, subprocess.SubprocessError, ValueError):   # no git, or not a checkout
        if changed and not uninstall:
            print(f"{path} names this machine's Python, and .github/ is usually committed: on another machine, or in "
                  "Copilot's cloud agent, the hook can't start, so Copilot denies every call there. Keep the file out "
                  "of the commit (add .github/hooks/tracekit.json to .git/info/exclude), or install the hooks for your "
                  "user instead (the same command without --project)")
        return
    exclude = os.path.join(project, exclude)   # --git-path is relative to the directory git ran in
    rel = os.path.relpath(os.path.join(os.path.realpath(project), os.path.relpath(path, project)), os.path.realpath(top))
    line = "/" + re.sub(r"([\\*?\[])", r"\\\1", rel.replace(os.sep, "/"))   # a pattern: a folder's `[1]` as written
    try:
        with open(exclude, encoding="utf-8", errors="surrogateescape", newline="") as f:
            text = f.read()
    except FileNotFoundError:
        text = ""
    lines = text.splitlines(keepends=True)
    if uninstall:
        kept = [x for x in lines if x.rstrip("\r\n") != line]
        if kept != lines:
            with open(exclude, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
                f.write("".join(kept))
            print(f"{line} removed from {exclude}")
        return
    if {line, line[1:]} & {x.rstrip("\r\n") for x in lines}:   # init's line, or the one its advice named
        return
    os.makedirs(os.path.dirname(exclude), exist_ok=True)
    with open(exclude, "a", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write(("\n" if text and not text.endswith("\n") else "") + line + "\n")
    print(f"{path} names this machine's Python: {line} added to {exclude}, so git leaves it out of commits (uninstall "
          "removes the line)")


def _copilot_claude_hooks(project):
    """Say when the project's Claude Code settings (the working directory's, for a user install) hold Tracekit's hook:
    Copilot CLI runs a repository's .claude hooks too."""
    from .install import _hook_summary, agent_loads
    root = project or os.getcwd()
    if not project and os.path.realpath(root) == os.path.realpath(os.path.expanduser("~")):   # ~/.claude: the user's
        return
    for name in ("settings.json", "settings.local.json"):
        p = os.path.join(root, ".claude", name)
        try:
            with open(p, encoding="utf-8") as f:
                ours = _hook_summary(agent_loads(f.read()))["events"]
        except (OSError, ValueError, AttributeError, TypeError):   # absent, or not a settings object
            continue
        if ours:
            print(f"{p} holds Tracekit's Claude Code hook, and Copilot CLI runs a repository's .claude hooks too: each "
                  "Copilot call here is decided and recorded twice, under two agent names. Install Tracekit's hook "
                  "for one of the two in this project, or both for your user")
            return


def _devin_claude_off(s, path):
    """Set read_config_from.claude to false in `s`, the Devin config at `path`, and say what that costs. -> whether `s`
    changed."""
    from .install import SettingsError
    rc = s.setdefault("read_config_from", {})
    if not isinstance(rc, dict):
        raise SettingsError(f"'read_config_from' in {path} must be an object; Tracekit did not change it.")
    if rc.get("claude") is False:
        return False
    rc["claude"] = False
    print(f"read_config_from.claude set to false in {path}: Devin no longer runs Claude Code's hooks (Tracekit's would "
          "decide each call a second time), nor reads its rules, skills, commands or MCP servers; set it back to true "
          "for those (uninstall leaves it)")
    return True


def _droid_settings_hooks(path):
    """The hooks in the settings.json beside Droid's hooks.json `path`, which Droid reads only while that is absent;
    None without a settings.json."""
    from .install import SettingsError, agent_loads
    settings = os.path.join(os.path.dirname(path), "settings.json")
    if not os.path.exists(settings):
        return None
    try:
        with open(settings, encoding="utf-8") as f:
            hooks = agent_loads(f.read()).get("hooks", {})
        if not isinstance(hooks, dict):
            raise ValueError("hooks must be an object")
    except (OSError, ValueError, AttributeError) as e:
        raise SettingsError(f"{settings}: {e}; Tracekit did not change it.") from e
    return hooks


def stdin_text():
    """A hook's payload, UTF-8 JSON (a byte order mark before it is dropped): read as bytes where stdin has them, since
    Windows decodes a pipe with its ANSI code page."""
    return sys.stdin.buffer.read().decode("utf-8-sig", "replace") if hasattr(sys.stdin, "buffer") else sys.stdin.read()


def jcode_payload(stdin, env=None):
    """jcode's hook payload as JSON text in Claude Code's field names. jcode sends a gate (pre_tool) the full tool input
    on stdin and everything else in JCODE_HOOK_* variables (docs/HOOKS.md). The
    separate variables are read, not JCODE_HOOK_PAYLOAD, which is cut at 16 KB with the input inside it. An observer's
    stdin is null (hooks.rs), so reading it never waits. A post_tool input longer than 16 KB is cut
    (JCODE_HOOK_TOOL_INPUT): it is read as the text it is."""
    env = os.environ if env is None else env
    ev = env.get("JCODE_HOOK_EVENT", "")
    p = {"hook_event_name": JCODE_EVENTS.get(ev, ev), "session_id": env.get("JCODE_HOOK_SESSION_ID"),
         "cwd": env.get("JCODE_HOOK_CWD"), "model": env.get("JCODE_HOOK_MODEL")}
    if ev in ("pre_tool", "post_tool"):
        text = env.get("JCODE_HOOK_TOOL_INPUT", "")
        p.update(tool_name=env.get("JCODE_HOOK_TOOL_NAME"), tool_input_text=text,
                 tool_input=stdin if ev == "pre_tool" and stdin.strip() else text)
    if ev == "post_tool":
        p.update(tool_call_id=env.get("JCODE_HOOK_TOOL_CALL_ID"), status=env.get("JCODE_HOOK_STATUS"),
                 error=env.get("JCODE_HOOK_ERROR"))
    if ev == "session_end":
        p["reason"] = env.get("JCODE_HOOK_SOURCE")
    if ev == "session_start":   # create (a new session), attach or resume (one with earlier content)
        src = env.get("JCODE_HOOK_SOURCE")
        p["source"] = "startup" if src == "create" else src
    return json.dumps(p)


def entry(harness=None, event=None):
    """event: the hook event the command names (OpenCode's plugin does), or None."""
    harness = harness or (sys.argv[1] if len(sys.argv) > 1 else "")
    if harness.endswith(";"):   # Qwen Code before 0.15.0 runs the Windows command under cmd.exe, which hands PowerShell's
        harness, event = harness[:-1], None   # tail (_command) to the hook as arguments: `qwen;`, then the tail's words
    if harness not in HARNESSES:
        closed = H.fail_closed()
        print(f"usage: python -m tracekit.agent_hooks {{{'|'.join(HARNESSES)}}} [EVENT]; "
              + ("blocking (fail-closed)" if closed else "allowing (fail-open)"), file=sys.stderr)
        return 2 if closed else 0
    raw, stdout = "", ClineAnswer(event) if harness == "cline" else sys.stdout
    try:
        raw = stdin_text()
        if harness == "jcode":
            raw = jcode_payload(raw)
        return run(harness, raw, stdout=stdout, event=event)
    except Exception as e:
        try:
            parsed = json.loads(raw)
            pre = (event or parsed.get("hook_event_name")
                   or (parsed.get("event") if harness == "goose" else None)) in PRE
        except Exception:
            pre = True   # unreadable: answered as a tool call
        # OpenCode's plugin passes the model's arguments unchecked: a call its hook can't decide doesn't run, as when
        # the hook can't start; nor, in any hook, one whose payload nests too deep to read
        closed = event in PRE or (harness == "gptme" and pre) or isinstance(e, RecursionError) or H.fail_closed()
        print(f"[tracekit] {harness} hook error ({e}); "
              + ("allowing (fail-open)" if not closed else "blocking" if pre else "event not recorded"), file=sys.stderr)
        _reply(harness, stdout, not closed, str(e), pre)
        return _exit(harness, 2 if closed else 0, pre)


if __name__ == "__main__":
    sys.exit(entry(*sys.argv[1:3]))
