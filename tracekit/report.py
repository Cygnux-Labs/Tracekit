"""`tracekit report`: what the agents did in a window, on one page, from the v2 signer's store
(docs/viewer.md#weekly-report).

For "what did our coding agents do this week?": the runs with a record in the window, by agent and identity; their
tool calls by decision; work done (files, pushes, commits, tests, builds, tokens and optional cost); the holds, who
answered them and the longest wait; the denies and flags by rule, each with up
to two example calls; the gaps by kind; and whether each run verifies. --security prints a separate page for a
security reviewer. --data prints the files changed, paths file tools named and hosts observed or named, per run. With
--content, it reads work-done commands
from the dev signer's vault, or opens a same-user signer over --data-dir; each read adds a signed content.accessed
record. Without --content it does not read work-done commands. --prices adds model cost from tracekit cost's price
table. It reads the store as `tracekit view` does
(signer.service.reader, without the signer's lock, so the signer keeps running) and checks each run with view.check
(verify.v2 on the run's bundle, against the store's own log key or --log-vkey). Before any run is placed, every record
of the store, in every tenant and the signer's own runs, is checked against the newest checkpoint (_check_store): a
run holding a record that fails is listed as failed whatever its tenant and times, and one no checkpoint covers yet as
pending, so no time, tenant or run_id the store alone vouches for leaves a run out. A run is placed in the window by
its first and last records the checkpoint covers. Counts are of the records that verified, up to the newest
checkpoint, in the window; a run that fails is listed, never counted, and the command exits 1. A call is named as the
viewer names it: its tool and the field the tool is known by, from the dev signer's content vault when that signer is
running (view.dev_content_source: redacted arguments, and only those that open their record's commitment; each read
is a signed content.accessed record), else that its arguments aren't shown. It never starts a signer. An operator summary, not
evidence: its last lines say how to hand evidence over. --share prints its counts alone, for a person to post as a field
report (docs/field-reports.md), and reads no content.

    tracekit report [--dev | --config signer.yaml | --data-dir DIR] [--log-vkey VKEY] [--since 7d|24h|DATE]
                    [--until DATE] [--tenant T] [--content] [--prices FILE] [--json]
                    [--data | --security | --share] [--merged DIR [--branch B] [--forge github|none]]

--merged DIR adds how many lines the verified runs wrote reached a branch of the repository at DIR, by whether a person
reviewed them (merged.py).

--json --share is refused.
"""
import argparse
import bisect
import collections
import datetime
import glob
import json
import math
import os
import re
import shlex
import statistics
import sys
import tempfile
import textwrap
import time

from . import (__version__, agent_hooks, bundle_v2, constraints, egress, findings_effects, findings_text, fleet,
               lessons, spool, view)
from .agent_hooks import AGENT_NAMES
from .core import local_time, middle, one_line
from .format import canon, checkpoint
from .merkle import leaf_hash
from .merkle.tiles import MemoryTileStore, Tree
from .policy import subject
from .policy2 import compile as policy_compile
from .policy2 import classes as policy_classes
from .policy2 import shell as shell_parser
from .sdk import autospawn
from .sdk.client import Client, SignerUnavailable
from .signer.pipeline import SIGNER_RUN
from .signer.service import _escaped, dev_data_dir, load_config
from .storage.base import StorageCorrupt, StorageUnavailable
from .usage import Prices
from .why.import_v2 import _call_id, _calls
from .why.core import ts_seconds
from .why.signed import EvidenceAlert

DECISIONS = ("allow", "flag", "ask", "deny")
EXAMPLES = 2   # calls kept per rule
FAST_S = 2   # an approval answered sooner than this was likely not read
UNREAD_HOLDS = 20   # a person's approvals, with no rejection, before the report says approvals may not be read
FLAGS_SHOWN = 6   # flag rules the text lists; --json has them all
CALL_WIDTH = 72   # characters of a call's arguments shown
TOP_GAPS = 3   # runs named under the gaps
EDITED = "was edited in the store (its hash doesn't match its event): listed whatever its tenant and times"
STORE_FAILED = "the store doesn't match the signer's checkpoint: listed whatever its times"
NO_ARGS = "arguments not shown (the record holds only their salted hash)"
SHARE_NOTE = ("an agent name or rule id that isn't Tracekit's own is counted as \"other\" or \"custom rule\": read it "
              "before you post")
# the names Tracekit's own hooks and tools give a run (integrations/claude_code.py, agent_hooks, follow.py,
# why/signed.py): --share prints these, and counts any other, which a script, a person or an agent chose, as "other"
AGENTS = {"claude-code", *AGENT_NAMES.values(), "agentsh", "tracekit-why"}


_CODING_TOOLS = policy_compile.tools(
    os.path.join(os.path.dirname(policy_compile.__file__), "packs", "coding.yaml"))


def _shell_tools():
    """Shell names from the shipped coding pack and every agent_hooks table that maps a raw name to Bash."""
    packed = {name for name, cls in _CODING_TOOLS.items() if cls == "shell"}
    effects = {name for name, kinds in findings_effects.KINDS.items() if kinds == findings_effects.ALL}
    mapped = {name for table in vars(agent_hooks).values() if isinstance(table, dict)   # CLINE_LEGACY too
              for name, canonical in table.items() if isinstance(name, str) and canonical == "Bash"}
    return frozenset({*effects, *packed, *mapped, "run_terminal_command", "execute_command"})


SHELL_TOOLS = _shell_tools()


def _data_tools():
    """File and fetch tools from Tracekit's shipped tool maps, not a report-only copy."""
    mapped = [(name, canonical) for table in vars(agent_hooks).values() if isinstance(table, dict)
              for name, canonical in table.items() if isinstance(name, str) and isinstance(canonical, str)]
    files = {name for name, cls in _CODING_TOOLS.items() if cls == "fs"}
    files.update({*policy_classes.FS_OPS, *lessons.READS})
    files.update(name for name, canonical in
                 policy_classes.DEEP_AGENTS_TOOLS.items()
                 if canonical in files)
    files.update(name for name, canonical in mapped if canonical in files)
    fetches = {name for name, cls in _CODING_TOOLS.items() if cls in ("http", "browser")}
    fetches.update(name for name, canonical in mapped if canonical == "WebFetch")
    fetches.add("WebFetch")
    return frozenset(files), frozenset(fetches)


FILE_TOOLS, FETCH_TOOLS = _data_tools()
DATA_TOOLS = FILE_TOOLS | FETCH_TOOLS


def _canonical_tool(tool):
    """The canonical name an agent hook's tool-name translation table gives `tool`."""
    for name, table in vars(agent_hooks).items():
        if name.endswith("_TOOLS") and isinstance(table, dict) and isinstance(table.get(tool), str):
            return table[tool]
    return tool


EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _work_row():
    return {"files": {"reported": 0, "created": 0, "modified": 0, "deleted": 0, "more": 0,
                      "truncated": 0},
            "pushes": {"asked": 0, "ran": 0, "failed": 0, "denied": 0},
            "commits": {"asked": 0, "made": 0},
            "tests": {"asked": 0, "ran": 0, "passed": 0},
            "builds": {"asked": 0, "ran": 0, "passed": 0},
            "shell_calls": {"total": 0, "read": 0, "complete": True},
            "tokens": 0, "model_turns": 0, "model_turns_without_usage": 0,
            "cost": None, "unpriced_tokens": 0}


def _add_work(dst, src):
    for part in ("files", "pushes", "commits", "tests", "builds"):
        for key, value in src[part].items():
            dst[part][key] += value
    for key in ("tokens", "model_turns", "model_turns_without_usage", "unpriced_tokens"):
        dst[key] += src[key]
    dst["shell_calls"]["total"] += src["shell_calls"]["total"]
    dst["shell_calls"]["read"] += src["shell_calls"]["read"]
    dst["shell_calls"]["complete"] = dst["shell_calls"]["read"] == dst["shell_calls"]["total"]
    if src["cost"] is not None:
        dst["cost"] = (dst["cost"] or 0) + src["cost"]


# a runner's options that take the next word as their value, before its subcommand (`pnpm --filter a test`)
_RUNNER_VALUES = {"npm": ("--prefix", "-w", "--workspace"), "pnpm": ("--filter", "-F", "-C", "--dir"),
                  "yarn": ("--cwd",), "bun": ("--cwd",), "go": ("-C",), "cargo": ("--manifest-path", "-Z"),
                  "mvn": ("-f", "--file", "-pl", "--projects", "-P", "--activate-profiles"),
                  "gradle": ("-p", "--project-dir"), "dotnet": ()}
_PYTHON = re.compile(r"python(\d+(\.\d+)?)?|py")
_PYTHON_VALUES = ("-W", "-X", "--check-hash-based-pycs")
_SHORT_INFO_OPTIONS = {"pytest": ("-V", "-h"), "py.test": ("-V", "-h"), "tox": ("-h",),
                       "nox": ("-h",), "jest": ("-h",), "vitest": ("-h",), "mocha": ("-h",),
                       "rspec": ("-h",), "phpunit": ("-h",), "ctest": ("-h",), "tsc": ("-v", "-h"),
                       "cargo": ("-V", "-h"), "go": ("-h",), "make": ("-h",), "build": ("-h",),
                       "npm": ("-h",), "yarn": ("-h",), "pnpm": ("-h",), "bun": ("-h",),
                       "mvn": ("-h",), "gradle": ("-h",), "dotnet": ("-h",),
                       "flutter": ("-h",), "sbt": ("-h",), "unittest": ("-h",), "just": ("-h",),
                       "deno": ("-h",), "mix": ("-h",), "swift": ("-h",), "bazel": ("-h",),
                       "bazelisk": ("-h",), "rake": ("-h",), "vite": ("-h",), "next": ("-h",),
                       "webpack": ("-h",), "docker": ("-h",), "cmake": ("-h",)}


def _short_flag(args, flag, values):
    """Whether a single-dash option cluster has `flag` before its first value-taking option."""
    for word in args:
        if word == "--":
            break
        if len(word) > 1 and word[0] == "-" and word[1] != "-":
            flags = word[1:]
            first_value = min((flags.find(letter) for letter in values if letter in flags), default=len(flags))
            if flag in flags[:first_value]:
                return True
    return False


def _no_work(name, args):
    """Whether this invocation only asks for information or a dry run.

    Long help/version options are common enough to recognize for every matched tool. Short options are limited to
    tools where this classifier knows their meaning; runner-specific collection, listing, dry-run and watch options
    are also non-executing.
    """
    options = set()
    for word in args:
        if word == "--":
            break
        if word.startswith("-"):
            options.add(word)
    if options & {"--version", "--help"} or options & set(_SHORT_INFO_OPTIONS.get(name, ())):
        return True
    if name in ("pytest", "py.test") and options & {"--collect-only", "--co"}:
        return True
    if name == "make" and (options & {"--dry-run", "--just-print", "--recon"} or
                           _short_flag(args, "n", "CfIoWjl")):
        return True
    if name == "rake" and ("--dry-run" in options or _short_flag(args, "n", "CDefIEjprRtTW")):
        return True
    if name == "gradle" and options & {"--dry-run", "-m"}:
        return True
    if name == "jest" and "--listTests" in options:
        return True
    if name == "vitest" and args[:1] == ["list"]:
        return True
    return name == "webpack" and (options & {"--watch", "-w"} or args[:1] in (["serve"], ["watch"]))


def _subcommand(name, rest):
    """(subcommand, its arguments) of runner `name` past its leading options, a cargo `+toolchain` and a yarn
    `workspace NAME`; (None, []) when there is none."""
    values, i = _RUNNER_VALUES.get(name, ()), 0
    while i < len(rest):
        word = rest[i]
        if name == "yarn" and word == "workspace":
            i += 2
        elif word in values:
            i += 2
        elif word.startswith("-") or name == "cargo" and word.startswith("+"):
            i += 1
        else:
            return word, rest[i + 1:]
    return None, []


def _work_command(command):
    """The report-only test/build categories actually invoked by one shell call; an unread line matches nothing.

    ``mvn verify`` is a build here: one invocation is not also counted as a test merely because that lifecycle phase
    normally runs tests before packaging.
    """
    try:
        commands = [c["argv"] for c in shell_parser.parse(command) if c.get("argv")]
    except shell_parser.ParseError:
        return frozenset()
    found = set()
    for argv in commands:
        name, rest = os.path.basename(argv[0]), argv[1:]
        if _PYTHON.fullmatch(name):
            i = 0
            while i < len(rest) and rest[i].startswith("-") and rest[i] != "-m" and rest[i] != "-c":
                i += 2 if rest[i] in _PYTHON_VALUES else 1
            if rest[i:i + 1] == ["-m"] and i + 1 < len(rest):
                module, args = rest[i + 1], rest[i + 2:]
                found.update(("test",) if module in ("pytest", "unittest") and not _no_work(module, args) else
                             ("build",) if module == "build" and not _no_work(module, args) else ())
        if (name in ("pytest", "py.test", "tox", "nox", "jest", "vitest", "mocha", "rspec", "phpunit", "ctest")
                and not _no_work(name, rest)):
            found.add("test")
        runner = {"gradlew": "gradle", "mvnw": "mvn"}.get(name, name)
        sub, args = (_subcommand(runner, rest) if runner in _RUNNER_VALUES or
                     runner in ("yarn", "bun", "just", "bazel", "bazelisk", "deno", "rake", "swift", "mix",
                                "sbt", "flutter", "vite", "next", "docker") else (None, []))
        script = args[0] if sub == "run" and args else sub
        no_work = _no_work(runner, rest)
        if (runner in ("npm", "yarn", "pnpm", "bun") and script and
                (script in ("test", "t") or script.startswith("test:")) and not no_work):
            found.add("test")
        if ((runner in ("go", "cargo", "mvn", "dotnet") and sub == "test" or
             runner == "gradle" and sub in ("test", "check") or
             runner in ("just", "bazel", "bazelisk", "deno", "swift", "mix", "sbt", "flutter") and sub == "test" or
             runner == "rake" and sub in ("test", "spec")) and not no_work):
            found.add("test")
        if name == "make" and {"test", "check"} & set(_make_targets(rest)) and not _no_work(name, rest):
            found.add("test")
        if ((name == "tsc" or runner in ("go", "cargo", "bazel", "swift") and sub == "build" or
             runner == "gradle" and sub == "build" or runner == "deno" and sub == "compile" or
             runner in ("vite", "next", "docker") and sub == "build" or
             runner == "docker" and sub in ("buildx", "image") and args[:1] == ["build"] or name == "webpack" or
             name == "cmake" and "--build" in rest) and not no_work):
            found.add("build")
        if runner in ("npm", "yarn", "pnpm", "bun") and sub == "run" and script == "build" and not no_work:
            found.add("build")
        if runner == "mvn" and sub in ("package", "install", "verify") and not no_work:
            found.add("build")
        if name == "make" and {"all", "build"} & set(_make_targets(rest)) and not _no_work(name, rest):
            found.add("build")
    return frozenset(found)


def _commit_command(command):
    """Whether constraints found a commit other than a direct `git commit --dry-run`."""
    if "commit" not in constraints.shell({"command": command})["git"]:
        return False
    try:
        commits = [c["argv"] for c in shell_parser.parse(command)
                   if c["argv"] and c["argv"][0] == "git" and constraints._git_command(c["argv"][1:]) == "commit"]
    except shell_parser.ParseError:
        return True
    return not commits or any(not _dry_run(argv[1:]) for argv in commits)


# git commit's options that take the next word as their value (a message can read "--dry-run")
_COMMIT_VALUES = frozenset(("-m", "--message", "-F", "--file", "-C", "--reuse-message", "-c", "--reedit-message",
                            "--author", "--date", "-t", "--template", "--fixup", "--squash", "--cleanup",
                            "--pathspec-from-file", "--git-dir", "--work-tree", "--namespace", "--config-env"))


def _dry_run(args):
    """Whether a git command's arguments `args` (past `git`) ask for `--dry-run` as an option, not as a value."""
    skip = False
    for word in args:
        if skip:
            skip = False
        elif word == "--":
            return False
        elif word in ("--dry-run", "--short", "--porcelain", "--long"):   # git: the last three imply --dry-run
            return True
        else:   # a short-option cluster ending in a value option (`-am MSG`) takes the next word too
            skip = word in _COMMIT_VALUES or len(word) > 2 and word[0] == "-" and word[1] != "-" and word[-1] in "mFCct"
    return False


def _make_targets(rest):
    """make's targets in its arguments `rest`: the words that are no option, option value or VAR=value (-j and -l take
    a value only when the next word is a number)."""
    out, skip = [], False
    for i, word in enumerate(rest):
        if skip:
            skip = False
        elif word in ("-C", "--directory", "-f", "--file", "--makefile", "-I", "--include-dir", "-o", "--old-file",
                      "--assume-old", "-W", "--what-if", "--new-file", "--assume-new"):
            skip = True
        elif word in ("-j", "--jobs", "-l", "--load-average"):
            skip = i + 1 < len(rest) and rest[i + 1].replace(".", "", 1).isdigit()
        elif not word.startswith("-") and "=" not in word:
            out.append(word)
    return out


def _turns_without_usage(records):
    """Model turns with no usage object: responses joined by a shared exchange or tool_use id, directly or through
    another response, are one turn, which fleet._turns counts when any of them has usage. A response without any id
    can't be joined at all, so each such record counts."""
    def ids(d):
        uses = d.get("tool_uses") if isinstance(d.get("tool_uses"), list) else []
        return {k for k in ["x" + str(d["exchange_id"]) if d.get("exchange_id") is not None else None,
                            *("t" + str(x["id"]) for x in uses if isinstance(x, dict) and x.get("id") is not None)]
                if k}
    responses = [r["event"].get("data") or {} for r in records
                 if r["event"]["type"] == "model.exchange" and (r["event"].get("data") or {}).get("phase") == "response"]
    parent = {}

    def root(k):
        while parent.setdefault(k, k) != k:
            parent[k] = parent[parent[k]]
            k = parent[k]
        return k
    keyed = [(d, sorted(ids(d))) for d in responses]
    for _, keys in keyed:   # records sharing an id, directly or through another record, are one turn
        for k in keys[1:]:
            parent[root(k)] = root(keys[0])
    counted = {root(keys[0]) for d, keys in keyed if keys and isinstance(d.get("usage"), dict)}
    missing = {root(keys[0]) for d, keys in keyed if keys and not isinstance(d.get("usage"), dict)}
    n = len(missing - counted) + sum(1 for d, keys in keyed if not keys and not isinstance(d.get("usage"), dict))
    return n


def _unknown_work_counts(row):
    """Expose JSON uncertainty: no readable shell call makes each command-derived count null.

    `shell_calls.complete` is false for both partial and wholly unread command sets; callers distinguish them with
    `read`. A row with no shell calls is complete and its zero counts are real.
    """
    if row["shell_calls"]["total"] and not row["shell_calls"]["read"]:
        for part in ("pushes", "commits", "tests", "builds"):
            row[part] = dict.fromkeys(row[part])
    return row


def _work_done(runs, args, prices=None, prices_source=None):
    """Work done from verified records; `args` is opened content keyed by (run key, run_seq)."""
    total, by_agent, by_identity = _work_row(), {}, {}
    for key, agent, identity, records in runs:
        row = _work_row()
        for rec in records:
            e, d = rec["event"], rec["event"].get("data") or {}
            if e["type"] == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list):
                row["files"]["reported"] += 1
                for change in d["changes"]:
                    if isinstance(change, dict) and change.get("op") in ("created", "modified", "deleted"):
                        row["files"][change["op"]] += 1
                if type(d.get("more")) is int and d["more"] > 0:
                    row["files"]["more"] += d["more"]
                row["files"]["truncated"] += d.get("truncated") is True
        for _, model, *counts in fleet._turns(records):
            row["model_turns"] += 1
            n = sum(counts)
            row["tokens"] += n
            cost = fleet._usd(prices, model, counts)
            if cost is None:
                row["unpriced_tokens"] += n
            else:
                row["cost"] = (row["cost"] or 0) + cost
        row["model_turns_without_usage"] += _turns_without_usage(records)
        calls = _calls(records)
        held_results = _held_results(calls)
        for call in calls.values():
            if (call.get("approval") or {}).get("retry_of"):
                continue
            e = call["decision"]["event"]
            d = e.get("data") or {}
            if d.get("tool") not in SHELL_TOOLS:
                continue
            row["shell_calls"]["total"] += 1
            body = args.get((key, e["run_seq"]))
            command = findings_text.shell_command(body)
            if command is None:
                continue
            row["shell_calls"]["read"] += 1
            row["shell_calls"]["complete"] = row["shell_calls"]["read"] == row["shell_calls"]["total"]
            result = call.get("result") or held_results.get(call["seq"])
            ran, passed = result is not None, bool(result and result["event"].get("data", {}).get("ok") is True)
            actions = constraints.shell({"command": command})
            if "push" in actions["git"]:
                row["pushes"]["asked"] += 1
                row["pushes"]["ran"] += ran
                row["pushes"]["failed"] += bool(result and not passed)
                row["pushes"]["denied"] += d.get("decision") == "deny"
            if _commit_command(command):
                row["commits"]["asked"] += 1
                row["commits"]["made"] += passed
            categories = _work_command(command)
            if "test" in categories:
                row["tests"]["asked"] += 1
                row["tests"]["ran"] += ran
                row["tests"]["passed"] += passed
            if "build" in categories:
                row["builds"]["asked"] += 1
                row["builds"]["ran"] += ran
                row["builds"]["passed"] += passed
        _add_work(total, row)
        for table, name in ((by_agent, agent or "?"), (by_identity, identity or "?")):
            _add_work(table.setdefault(name, _work_row()), row)
    total["shell_calls"]["complete"] = total["shell_calls"]["read"] == total["shell_calls"]["total"]
    return {**_unknown_work_counts(total),
            "by_agent": dict(sorted((k, _unknown_work_counts(v)) for k, v in by_agent.items())),
            "by_identity": dict(sorted((k, _unknown_work_counts(v)) for k, v in by_identity.items())),
            "prices": prices and {"source": prices_source, "currency": prices.currency, "models": len(prices.models)},
            "currency": prices.currency if prices else None}


def when(value, now=None):
    """--since/--until as seconds since the epoch: `<N>d`, `<N>h` or `<N>m` before now, or an ISO 8601 date or time
    (UTC unless it names its offset), in either case; one a UTC date can name (years 1 to 9999). tracekit audit's
    --since too."""
    value = value.strip()
    m = re.fullmatch(r"(\d+)([dhm])", value.lower())
    try:
        if m:
            t = (time.time() if now is None else now) - int(m[1]) * {"d": 86400, "h": 3600, "m": 60}[m[2]]
        else:
            d = datetime.datetime.fromisoformat(re.sub(r"[Zz]$", "+00:00", value))
            t = (d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)).timestamp()
        EPOCH + datetime.timedelta(seconds=t)   # it raised once the report was built: minutes later
    except OverflowError:
        raise argparse.ArgumentTypeError(f"{value[:40]!r} is out of range") from None
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value[:40]!r} is not 7d, 24h, 30m or an ISO date such as 2026-10-22") \
            from None
    return t


def call_text(tool, args):
    """A call as the viewer names it (policy.subject, as terminal.html's subject): its tool and the field that tool is
    known by, else its arguments; NO_ARGS without them."""
    if args is None:
        return f"{tool} · {NO_ARGS}"
    return f"{one_line(tool)} {middle(one_line(subject(tool, args)), CALL_WIDTH, '…')}"


def running():
    """A client of the dev signer that is running (autospawn.status's lookup): one that starts none, so a report with
    no signer running reads the store alone."""
    try:
        path, token = autospawn.address(autospawn.signer_dir(create=False))
    except ValueError as e:   # Windows: an endpoint.json without a port and token, or not JSON: no signer to read
        raise SignerUnavailable(str(e)) from None
    return Client(path, token=token)


def store_flags(config, data_dir, public=False):
    """`--config` or `--data-dir` flags for a follow-up CLI command (`public`: omit local directory paths)."""
    if config:
        return f" --config {shlex.quote(os.path.basename(config) if public else config)}"
    if data_dir:
        return " --data-dir <data-dir>" if public else f" --data-dir {shlex.quote(os.path.abspath(data_dir))}"
    return ""


def _check_store(r, size, root):
    """Every record of reader `r`, checked against the signer's checkpoint of `size` records and root `root` before any
    run is placed or counted, in every tenant and the signer's own runs, as verify.v2 checks a record: its hash is its
    event's, it is stored under the run its event names, and the hashes of the first `size` records make `root`. A
    store files a record under the tenant and run_id it holds (a file store reads them from the record), so an edit of
    those alone moves it to another run, the signer's or another tenant's: its hash then no longer matches.

    Returns (what fails the store as a whole, else None; {(tenant, run_id): what fails that run, for each run holding
    an edited record}; how many records were edited; how many records the store holds)."""
    tree, edited, n, count = Tree(MemoryTileStore()), {}, 0, 0
    for x in r.iter_range(0, sys.maxsize):
        seq, n = n, n + 1
        try:
            e = x["event"]
            key = e["tenant"], e["run_id"]
            seqs = (r.runs.get(key) or {}).get("seqs", ())
            i = bisect.bisect_left(seqs, seq)
            placed = e["seq"] == seq and i < len(seqs) and seqs[i] == seq   # a store may file it apart (Postgres)
            intact = canon.event_hash(e) == x["hash"]
            leaf = leaf_hash(bytes.fromhex(x["hash"][len("sha256:"):]))
        except (KeyError, TypeError, ValueError) as err:   # a record it can't read, or an event not canonical JSON
            return f"record {seq} can't be checked ({type(err).__name__})", edited, count, n
        if not placed:
            return f"record {seq} is stored under another run than the one it names", edited, count, n
        if not intact:
            count += 1
            edited.setdefault(key, f"record {seq} {EDITED}")
        if seq < size:
            tree.append(leaf)
    if tree.size < size:
        return f"the signer's checkpoint covers {size:,} records and the store holds {tree.size:,}", edited, count, n
    if size and tree.root() != root:
        return ("its records' hashes don't make the root of the signer's checkpoint: a record's hash was rewritten",
                edited, count, n)
    return None, edited, count, n


def no_content(problem, edited):
    """The line (told by report and view) for a store that failed its check: --content reads nothing from it."""
    return ("the store has an edited record" if edited else f"the store failed its check ({problem})") + \
        ", so commands aren't shown; run `tracekit signer fsck` to see it"


def _failed(rep):
    """The first failing check of verify.v2's report, with its first problem."""
    return next((f"{c['check']}: {(c['problems'] or [c['detail']])[0]}"[:200] for c in rep.checks
                 if c["status"] == "fail"), rep.integrity)


def _placed(tr, d):
    """(rule, why) of each rule decision `d` names, `why` as _tally's."""
    secs = tr.reads(d).get("secs") or {}
    return [(rule, secs[rule["id"]] == d["decision"] if rule["id"] in secs else True if rule["id"] == "no rule" else None)
            for rule in tr.rules(d) or [{"id": "no rule", "reason": ""}]]


def _hold_rules(tr, rules, records, waits, outcomes):
    """Each hold (`outcomes`: its decision's run_seq -> what it came to, view.review's of `records`) into `rules` by
    rule, as an "ask" row: how many it held, how many its first answer (`waits`, _tally's) approved, a person's or the
    run's own user's (an agent's is neither), and how many of those never approved were rejected or expired. An
    approval the signer let expire unused was still approved."""
    first = {w["call"]: w for w in waits}
    decided = {x["event"]["run_seq"]: x["event"]["data"] for x in records if x["event"]["type"] == "policy.decision"}
    for seq, outcome in outcomes.items():
        w = first.get(seq) or {}
        for rule, why in _placed(tr, decided[seq]):
            g = rules.setdefault(("ask", rule["id"], why), {
                "decision": "ask", "rule": rule["id"], "why": why, "reason": rule["reason"], "count": 0,
                "examples": [], "approved": 0, "rejected_or_expired": 0})
            g["count"] += 1
            g["approved"] += bool(w.get("approved")) and w["by"] != "agent"
            g["rejected_or_expired"] += not w.get("approved") and \
                outcome.removesuffix(" · ran anyway") in ("rejected", "expired")


def _tally(key, records, tr, rules, unread):
    """Run `key`'s verified `records` in the window into `rules` ((decision, rule id, why) -> its count and up to
    EXAMPLES decisions, for each rule that matched a denied or flagged call; `why`: True for a rule of the section of
    that decision, False for one of another section that also matched, None for one this report can't place: an
    engine check, which has no section, or any rule of a policy it can't read) and `unread` (the denies and flags
    decided under a policy it can't read). Returns the calls held for a person (decided ask: tool_use_id -> when, its
    tool and its decision record) and, for each hold answered (its decision's run_seq: `call`), how long it waited for
    its first answer, an answer to the approval request made for that decision, as view.review files it. What became
    of each hold is view.review's."""
    from .why.import_v2 import _call_id, held_calls
    folds, owners = held_calls(records)
    # tool_use_id -> (when it was held, its tool, its record); a hold -> (when it was held, its tool); a hold -> its wait;
    # tool_use_id, and (tool_use_id, attempt) -> its latest decision (a retry with its id: the held call's)
    held, asked, waits, cur = {}, {}, {}, {}
    for x in records:
        e = x["event"]
        t, d = e["type"], e.get("data") or {}
        if t == "policy.decision":
            seq = cur[d.get("tool_use_id")] = cur[d.get("tool_use_id"), e.get("attempt")] = \
                folds.get(e.get("run_seq"), e.get("run_seq"))
        if t == "policy.decision" and d.get("decision") in ("deny", "flag"):
            unread[d["decision"]] += d.get("policy_hash") not in tr.reasons
            for rule, why in _placed(tr, d):
                g = rules.setdefault((d["decision"], rule["id"], why), {
                    "decision": d["decision"], "rule": rule["id"], "why": why, "reason": rule["reason"], "count": 0,
                    "examples": []})
                g["count"] += 1
                if why and len(g["examples"]) < EXAMPLES:
                    g["examples"].append((key, x))
        elif t == "policy.decision" and d.get("decision") == "ask":
            held.setdefault(d.get("tool_use_id"), (ts_seconds(e["ts"]), d.get("tool"), x))
            asked.setdefault(seq, (ts_seconds(e["ts"]), d.get("tool")))
        elif t == "approval" and d.get("decision") in ("approve", "reject"):
            # the decision its request was for; with no request in the window, the latest under its call id and attempt
            own = _call_id(x)
            seq = owners.get(d.get("approval_id"), cur.get(own if e.get("attempt") is None else (own, e.get("attempt"))))
            if seq in asked:
                took = ts_seconds(e["ts"]) - asked[seq][0]
                waits.setdefault(seq, {"call": seq, "seconds": round(took), "took": took, "tool": asked[seq][1],
                                       "run_id": key[1], "approved": d["decision"] == "approve",
                                       "approver": view._who(d["approver_identity"])
                                       if d.get("approver_identity") else d.get("approver") or "unknown",
                                       "by": "agent" if d.get("approver_kind") == "agent" else
                                       "self" if d.get("self_approved") else "person"})
    return held, list(waits.values())


def _security_tally(key, records, policy_calls, policy_runs, observed_runs):
    """Security-page counts from one verified run while build already has its in-window records."""
    for call in _calls(records).values():
        policy_hash = (call["decision"]["event"].get("data") or {}).get("policy_hash")
        policy_calls[policy_hash] += 1
        policy_runs[policy_hash].add(key)
    for record in records:
        if record["event"]["type"] == "effect.observed":
            observed_runs.add(key)


def _named_paths(tool, body):
    """Paths a file tool's opened arguments name, using the repository's path-key tables."""
    if not isinstance(body, dict):
        return []
    keys = lessons.READS.get(_canonical_tool(tool), policy_classes.PATH_KEYS)
    values = [body.get(k) for k in keys]
    values += body.get("paths", []) if isinstance(body.get("paths"), list) else []
    return list(dict.fromkeys(x for x in values if isinstance(x, str) and x))


def _named_hosts(_tool, body):
    """Hosts a fetch tool's opened URL arguments name; never URL paths, queries or userinfo."""
    if not isinstance(body, dict):
        return []
    urls = [body.get("url"), *(body.get("urls", []) if isinstance(body.get("urls"), list) else [])]
    hosts = []
    for url in urls:
        if isinstance(url, str):
            info = policy_classes.url_info(url)
            readings = [info.get("host")]
            if info.get("ambiguous"):
                try:
                    raw = policy_classes.urlsplit(
                        policy_classes.with_scheme(url)).hostname
                    host = policy_classes._canonical_host(raw) if raw else None
                    if host is not policy_classes._BAD:
                        readings.append(host)
                except ValueError:
                    pass
            readable = []
            for reading in readings:
                if not isinstance(reading, str):
                    continue
                brackets = reading.startswith("[") and reading.endswith("]")
                host = reading[1:-1] if brackets else reading
                try:
                    checked = host.encode("idna").decode("ascii")
                except UnicodeError:
                    continue
                if egress.HOST.fullmatch(checked):
                    readable.append(f"[{checked}]" if brackets else checked)
            readable = list(dict.fromkeys(readable))
            hosts.extend({"host": host, "unreadable": False}
                         for host in readable)
            if not readable:
                hosts.append({"host": None, "unreadable": True})
    return list({(x["host"], x["unreadable"]): x for x in hosts}.values())


def _held_results(calls):
    """Held call seq -> the latest retry result that consumed its approval."""
    ran_by = {(c.get("approval") or {}).get("ran_by"): c
              for c in calls.values()}
    results = {}
    for call in calls.values():
        approval = call.get("approval") or {}
        if approval.get("retry_of") and call.get("result") is not None:
            held = ran_by.get(_call_id(call["decision"]))
            if held is not None:
                results[held["seq"]] = call["result"]
    return results


def _call_outcome(call, calls, held_results=None, final_missing=False,
                  approved_retry_outside=False):
    """The short outcome placed beside a path or host an agent asked a tool to use."""
    decision = call["decision"]["event"].get("data") or {}
    result = call.get("result")
    if result is None and (call.get("approval") or {}).get("ran_by"):
        result = (held_results if held_results is not None else _held_results(calls)).get(call["seq"])
    if result is not None:
        return "ran"
    if decision.get("decision") == "deny":
        return "denied: never ran"
    approval = (call.get("approval") or {}).get("decision")
    if approval == "reject":
        return "rejected: never ran"
    if decision.get("decision") == "ask" and approval is None:
        if final_missing:
            return "no answer recorded yet, run not finalized in what was checked"
        return "unanswered: never ran"
    if approval == "approve" and approved_retry_outside:
        return "approved; its retry is outside what was checked"
    if approval in ("expired", "abandoned", "revoked"):
        return f"{approval}: never ran"
    return "no result"


def _data_report(runs, opened, content_requested, unread_reasons=None,
                 content_read=None, approved_retries_outside=None):
    """The --data object from verified runs already read and checked by build."""
    if content_read is None:
        content_read = content_requested
    rows = []
    for key, agent, identity, records in runs:
        unread_reason = (unread_reasons or {}).get(key, NO_ARGS)
        effects = [r for r in records if r["event"]["type"] == "ext" and
                   (r["event"].get("data") or {}).get("name") == "workspace.effect" and
                   isinstance((r["event"].get("data") or {}).get("changes"), list)]
        changes, more, truncated = {}, 0, False
        effects_unread = None if not content_requested else 0
        if content_requested:
            for record in effects:
                e, d = record["event"], record["event"]["data"]
                body = opened.get((key, e["run_seq"]))
                paths = body.get("paths") if isinstance(body, dict) else None
                if not isinstance(paths, list) or len(paths) < len(d["changes"]):
                    effects_unread += len(d["changes"])
                    continue
                for change, path in zip(d["changes"], paths):
                    if isinstance(change, dict) and change.get("op") in ("created", "modified", "deleted") and \
                            isinstance(path, str):
                        changes[path] = change["op"]   # the last report for a path wins
        for record in effects:
            d = record["event"]["data"]
            if type(d.get("more")) is int and d["more"] > 0:
                more += d["more"]
            truncated |= d.get("truncated") is True

        calls = _calls(records)
        outside_approvals = (approved_retries_outside or {}).get(key, set())
        held_results = _held_results(calls)
        file_calls, fetch_calls, shell_calls, other_calls = [], [], 0, 0
        for call in calls.values():
            if (call.get("approval") or {}).get("retry_of"):
                continue
            e = call["decision"]["event"]
            tool = (e.get("data") or {}).get("tool")
            if not isinstance(tool, str) or not tool:
                continue
            if tool in FILE_TOOLS:
                file_calls.append(call)
            if tool in FETCH_TOOLS:
                fetch_calls.append(call)
            if tool in SHELL_TOOLS:
                shell_calls += 1
            elif tool not in DATA_TOOLS:
                other_calls += 1

        final = next((r["event"].get("data") or {} for r in reversed(records)
                      if r["event"]["type"] == "run.final"), None)
        final_missing = final is None

        def names(selected, extract, field):
            if not content_requested:
                return None, None
            found = {}
            unread = 0
            for call in selected:
                e = call["decision"]["event"]
                tool = (e.get("data") or {}).get("tool")
                body = opened.get((key, e["run_seq"]))
                if body is None:
                    unread += 1
                    continue
                outcome = _call_outcome(
                    call, calls, held_results, final_missing,
                    call["seq"] in outside_approvals)
                for value in extract(tool, body):
                    extra = value if isinstance(value, dict) else {field: value}
                    name_key = (extra.get(field), extra.get("unreadable", False))
                    item = found.setdefault(name_key, {
                        **extra, "tool": tool, "outcomes": []})
                    if outcome not in item["outcomes"]:
                        item["outcomes"].append(outcome)
            return list(found.values()), unread

        seen = {}
        network = ((final or {}).get("matrix") or {}).get("network") or {}
        observed = network.get("status") in ("observed", "enforced")
        observer_lost = any(
            r["event"]["type"] == "capture.gap"
            and (r["event"].get("data") or {}).get("kind") == "observer_lost"
            for r in records)
        reported_by = set()
        for record in records:
            e, d = record["event"], record["event"].get("data") or {}
            if e["type"] == "effect.observed":
                if d.get("kind") in ("net", "connect") and isinstance(d.get("host"), str) and d["host"]:
                    reported_by.add("observer" if d.get("kind") == "net" and not d.get("sensor") else "sensor")
                    row = seen.setdefault(d["host"], {"reports": 0,
                                                      "connections": 0,
                                                      "has_connections": False})
                    row["reports"] += 1
                    if type(d.get("connections")) is int:
                        row["connections"] += d["connections"]
                        row["has_connections"] = True
        path_names, path_unread = names(file_calls, _named_paths, "path")
        host_names, host_unread = names(fetch_calls, _named_hosts, "host")
        seen_hosts = []
        for host, counts in seen.items():
            connected = counts["has_connections"] and counts["connections"] > 0
            seen_hosts.append({"host": host,
                               "count": counts["connections"]
                               if connected else counts["reports"],
                               "unit": "connections" if connected else "reports"})
        if observer_lost:
            coverage = "lost"
        elif final_missing:
            coverage = "open"
        elif not (final or {}).get("matrix"):
            coverage = "unrecorded"
        elif observed:
            coverage = "observed"
        elif seen_hosts:
            coverage = "observer_uncovered" if reported_by == {"observer"} else "reported"
        else:
            coverage = "none"
        source = {"sensor": "a sensor", "observer": "an egress observer"}
        reported_source = " and ".join(source[k] for k in ("sensor", "observer") if k in reported_by) or None
        rows.append({"run": key[1], "agent": agent, "identity": identity,
                     "files_changed": {"reported": bool(effects), "count": sum(len(r["event"]["data"]["changes"])
                                                                                  for r in effects),
                                       "changes": ([{"path": path, "op": op}
                                                    for path, op in changes.items()]
                                                   if content_requested else None),
                                       "unread": effects_unread,
                                       "why": (unread_reason if (unread_reasons or {}).get(key) else
                                               "the hook's paths are not in the vault "
                                               "(redacted, expired or missing)") if effects_unread else None,
                                       "more": more, "truncated": truncated},
                     "paths_named": {"calls": len(file_calls),
                                     "names": path_names,
                                     "unread": path_unread,
                                     "why": unread_reason if path_unread else None},
                     "hosts_seen": {"coverage": coverage,
                                    "observed": observed,
                                    "observer_lost": observer_lost,
                                    "reported_by": reported_source,
                                    "hosts": seen_hosts},
                     "hosts_named": {"calls": len(fetch_calls),
                                     "names": host_names,
                                     "unread": host_unread,
                                     "why": unread_reason if host_unread else None},
                     "unlisted_calls": {"shell_calls": shell_calls,
                                        "other_calls": other_calls}})
    return {"content_read": content_read, "runs": rows,
            "not_listed": []}


def _data_coverage(records, since, until):
    """Final, observer-loss and approval context outside the window for the data page."""
    return [record for record in records
            if (record["event"]["type"] == "run.final" or
                record["event"]["type"] in ("approval", "approval.request") or
                record["event"]["type"] == "capture.gap" and
                (record["event"].get("data") or {}).get("kind") == "observer_lost")
            and not since <= ts_seconds(record["event"]["ts"]) < until]


def _approved_retries_outside(records, until):
    """Held-call run seqs whose consumed retry or retry result is at or after `until`."""
    from .why.import_v2 import held_calls
    calls = _calls(records)
    folds, _ = held_calls(records)
    outside = set()

    def cut(record):
        return record is not None and ts_seconds(record["event"]["ts"]) >= until

    by_seq = {record["event"]["run_seq"]: record for record in records}
    for retry_seq, held_seq in folds.items():
        call = calls.get(held_seq) or {}
        if cut(by_seq.get(retry_seq)) or cut(call.get("result")):
            outside.add(held_seq)

    for held in calls.values():
        ran_by = (held.get("approval") or {}).get("ran_by")
        if not ran_by:
            continue
        held_id = _call_id(held["decision"])
        retry = next((call for call in calls.values()
                      if _call_id(call["decision"]) == ran_by
                      and (call.get("approval") or {}).get("retry_of") == held_id), None)
        if retry and (cut(retry["decision"]) or cut(retry.get("result"))):
            outside.add(held["seq"])
    return outside


def _data_content_records(records):
    """Records whose private names the data page shows, with approved retries folded into their held call."""
    effects = [record for record in records if record["event"]["type"] == "ext" and
               (record["event"].get("data") or {}).get("name") == "workspace.effect"]
    decisions = [call["decision"] for call in _calls(records).values()
                 if not (call.get("approval") or {}).get("retry_of") and
                 call["decision"]["event"].get("data", {}).get("tool") in DATA_TOOLS]
    return effects + decisions


def _where(x):
    """Where an example call was made: its run, and the sub-agent the harness said made it."""
    return f"run {x['run_id']}" + (f", subagent {x['agent_id']} as reported" if x.get("agent_id") else "")


def _oversight(holds, waits, span):
    """How much of the holds a person answered, from the signed approval records. Each hold's first answer is one of:
    a person's (neither of the next two), the run's own user's answer to its own call (`self`: the agent runs as that
    user, so its rejection is no more a person's than its approval), or an agent approver's (model output); a hold with none is unanswered (expired, abandoned or still waiting),
    though an approval that expired after an answer still counts as answered. Time to answer (median and 90th
    percentile, nearest rank) and the approvals answered under FAST_S, which were likely unread, are a person's only.
    `span`: the window's seconds from its first record; holds a day only from a day of it."""
    total = sum(holds.values())
    people = [w for w in waits if w["by"] == "person"]
    took = sorted(w["took"] for w in people)
    approved = sum(w["approved"] for w in people)
    ag_app = sum(w["by"] == "agent" and w["approved"] for w in waits)
    ag_rej = sum(w["by"] == "agent" and not w["approved"] for w in waits)
    return {"total": total, "span_s": round(span), "per_day": round(total * 86400 / span, 1) if span >= 86400 else None,
            "approved": approved, "rejected": len(people) - approved,
            "self_answered": {"approved": sum(w["by"] == "self" and w["approved"] for w in waits),
                              "rejected": sum(w["by"] == "self" and not w["approved"] for w in waits)},
            "agent_answered": {"approved": ag_app, "rejected": ag_rej},
            "by_agent": ag_app + ag_rej,
            "unanswered": total - len(waits),
            "median_s": statistics.median(took) if took else None,
            "p90_s": took[math.ceil(0.9 * len(took)) - 1] if took else None,
            "fast_approvals": sum(w["approved"] and w["took"] < FAST_S for w in people)}


def _answer(a):
    """Who answered a hold (an entry of view.review's approvals), marked when they approved their own run's call (a
    rejection by the requester is no self-approval) or broke the glass."""
    return f"{a['approver']}" + " · self-approved" * (a["self_approved"] and a["decision"] == "approve") \
        + " · break-glass" * a["break_glass"]


def verify_store(cfg, vkeys, select, on_verified=None, say=None):
    """Open `cfg`'s store read-only, check its newest checkpoint and every record against it (`_check_store`), let
    `select(r, size, problem, edited)` choose runs to verify, read key records once, and verify each chosen run with
    `view.check`. `select` returns `(rows, targets)` where `targets` is a list of `(row, key, count)` triples for runs
    with `count > 0` covered records. Each target `row` has its `verdict` and `detail` updated in place; for verified
    runs, `on_verified(row, key, rep, records)` is called when provided, else `verified[key] = (rep, records)` is
    returned as `(store, rows, verified)`."""
    verified = {}
    with tempfile.TemporaryDirectory(prefix="tk-report-") as tmp:
        trust = view.write_trust(os.path.join(tmp, "trust.json"), vkeys)
        r = view.reader(cfg)
        try:
            cp = r.checkpoint_latest()
            if cp and cp[0] > r.tree.size:   # a checkpoint written while it opened: read again, as StoreFeed.refresh
                r.close()
                r = view.reader(cfg)
            size, root = 0, None   # of the checkpoint, once its signature is checked: what places a run in time
            if cp:
                try:
                    _, size, root, _ = checkpoint.open_note(cp[1], vkeys)
                except checkpoint.NoteError as e:
                    raise ValueError(f"the store's newest checkpoint doesn't verify against the log key it pins ({e}), "
                                     "so no run's time can be read from it: pin the signer's key with --log-vkey "
                                     "(tracekit signer vkey)") from None
            problem, edited, count, held = _check_store(r, size, root)
            store = {"verdict": "failed" if problem or edited else "verified",
                     "detail": problem or count and f"{count:,} record{'s' * (count != 1)} edited (a record's hash "
                     "doesn't match its event): each run holding one is listed FAILED" or
                     f"every record matches the signer's checkpoint of {size:,} records",
                     "records": held, "covered": size, "newer": max(held - size, 0)}
            rows, targets = select(r, size, problem, edited)
            if say and targets:
                say(f"checking {len(targets)} run{'s' * (len(targets) != 1)} ({sum(n for _, _, n in targets):,} records) "
                    "with the verifier, as tracekit view does: a busy week can take a minute")
            keys = None
            if size > 0 and targets:
                try:
                    keys = bundle_v2.key_records(r, size)
                except Exception:
                    # one that fails: each run's check reads them itself, and fails or errs on its own
                    pass
            checked_cache = {}
            for row, key, _ in targets:
                if key in checked_cache:
                    st, res = checked_cache[key]
                    row.update(st)
                    if res is not None:
                        if on_verified is not None:
                            on_verified(row, key, *res)
                        else:
                            verified[key] = res
                    continue
                try:
                    rep, code, _, records = view.check(r, *key, cp[1], trust, keys=keys)
                except Exception as x:   # one run never stops the others being reported, as in the viewer
                    st = {"verdict": "error", "detail": f"not checked: {type(x).__name__}: {x}"[:200]}
                    row.update(st)
                    checked_cache[key] = (st, None)
                    continue
                if code:
                    st = {"verdict": "failed", "detail": _failed(rep)}
                    row.update(st)
                    checked_cache[key] = (st, None)
                    continue
                st = {"verdict": "verified", "detail": rep.assurance.split(";")[0]}
                row.update(st)
                checked_cache[key] = (st, (rep, records))
                if on_verified is not None:
                    on_verified(row, key, rep, records)
                else:
                    verified[key] = (rep, records)
        finally:
            r.close()
    return store, rows, verified


def build(cfg, since, until, tenant=None, log_vkey=None, content=None, say=None, notes=(), prices=None,
          prices_source=None, work_content=False, security=False, data=False, data_content=False, merged=None):
    """The report (what --json prints) of the runs of config `cfg`'s store with a record in [since, until), seconds since
    the epoch, of `tenant` or of every tenant. `content(run_id, records)`: the retained arguments of those decisions
    ({run_seq: args}), view.dev_content_source's. `say(text)`: told how many runs are checked before the checks.
    `work_content`: add shell decisions to those read through `content`; without it, only example calls are read.
    `data`: add the --data object; `data_content`: read its private paths and call arguments.
    `notes`: lines the report shows as they are, such as why its calls show no arguments (the list that
    view.dev_content_source's `say` adds to while the report is built). `merged`: {cwd, branch, forge, api?}, to add
    the --merged object (merged.measure over the verified runs' workspace changes, read through `content`)."""
    vkeys, note = view.store_trust(cfg, log_vkey)
    tr = view.Translator(view.policy_reasons([cfg["policy"]] if cfg.get("policy") else [],
                                             cfg.get("data_dir") and os.path.join(cfg["data_dir"], "policies")))
    rules, waits, alerts, unread, hold_examples = {}, [], [], collections.Counter(), {}
    work_runs, data_runs, whole_runs = [], [], []   # whole_runs: every verified run's records, for --merged
    approved_retries_outside = {}
    totals = {k: collections.Counter() for k in ("decisions", "holds", "answered", "gaps", "retries")}
    words, first_ts = {}, None   # first_ts: the first record in the window, of any run
    outages = collections.Counter()   # the hooks' accounts of signer outages: windows, events, windows that failed their check
    policy_calls, policy_runs = collections.Counter(), collections.defaultdict(set)
    observed_runs = set()
    failed = []   # the store check's (problem, edited), told to `select`

    def select(r, size, problem, edited):
        failed[:] = [problem, edited]
        chosen = []   # (row, key, how many of its records to check: those the checkpoint covers)
        for key, run in sorted(r.runs.items()):
            why = edited.get(key) or problem and STORE_FAILED
            if not edited.get(key) and (key[1] == SIGNER_RUN[1] or tenant and key[0] != tenant):
                continue   # checked above: listed only when it holds an edited record
            covered = bisect.bisect_left(run["seqs"], size)
            placed = 0 if why else covered   # the records that place it in time, and that its check reads
            first, last = [next(r.iter_range(s, s + 1)) for s in (run["seqs"][0], run["seqs"][placed - 1])]
            if placed:   # its first and last records the checkpoint covers, checked above: their times are signed
                try:
                    if ts_seconds(last["event"]["ts"]) < since or ts_seconds(first["event"]["ts"]) >= until:
                        continue
                except (KeyError, TypeError, ValueError):   # a signed time it can't read: shown, its check says why
                    pass
            # a run no checkpoint covers, or one that fails: named from the store, never counted
            d = first["event"].get("data") or {}
            name = (d.get("agent") or {}).get("name") if isinstance(d.get("agent"), dict) else None
            chosen.append(({"tenant": key[0], "run_id": key[1], "agent": name if isinstance(name, str) else None,
                            "identity": view._who(d["identity"]) if isinstance(d.get("identity"), dict) else None,
                            "first_ts": first["event"].get("ts"), "last_ts": last["event"].get("ts"),
                            "state": None, "verdict": "failed" if why else "pending",
                            "detail": why or "no checkpoint covers it yet",
                            "calls": {}, "gaps": 0, "not_covered": len(run["seqs"]) - covered},
                           key, placed))
        return [row for row, *_ in chosen], [x for x in chosen if x[2]]

    def on_verified(row, key, rep, records):
        nonlocal first_ts
        mine = [x for x in records if since <= ts_seconds(x["event"]["ts"]) < until]
        work_runs.append((key, row["agent"], row["identity"], mine))
        if merged:
            whole_runs.append((key, records))
        if data:
            data_runs.append((key, row["agent"], row["identity"],
                              mine + _data_coverage(records, since, until)))
            approved_retries_outside[key] = _approved_retries_outside(records, until)
        first_ts = min([first_ts or until] + [ts_seconds(x["event"]["ts"]) for x in mine[:1]])
        outcomes = {}   # each hold's: what it came to
        rv = view.review(mine, rep, "verified", outcomes)
        row.update(state=view.review(records, rep, "verified")["state"], calls=dict(rv["decisions"]),
                   gaps=sum(rv["gaps"].values()))
        held, held_waits = _tally(key, mine, tr, rules, unread)
        waits.extend(held_waits)
        if security:
            _security_tally(key, mine, policy_calls, policy_runs, observed_runs)
        _hold_rules(tr, rules, mine, held_waits, outcomes)
        for outcome, call in rv["hold_examples"].items():   # the first call of each outcome, of any run
            if outcome not in hold_examples and call in held:
                hold_examples[outcome] = key, held[call][2]
        totals["decisions"].update(rv["decisions"])
        totals["holds"].update(rv["holds"])
        totals["retries"]["n"] += rv["retries"]
        # answers to the holds in the window only, as Holds counts them
        totals["answered"].update(_answer(a) for a in rv["approvals"]
                                  if a["decision"] in ("approve", "reject") and a["tool_use_id"] in held)
        totals["gaps"].update(rv["gaps"])
        lacks = spool.read(mine)[1]
        for x in mine:
            d = x["event"].get("data") or {}
            if x["event"]["type"] == "ext" and d.get("name") == "spool.window" and type(d.get("lines")) is int:
                cut = any(n.startswith("the seal counts")
                          for n in lacks.get((x["event"]["run_id"], x["event"].get("run_seq")), []))
                outages.update(windows=1, events=d["lines"], failed=d.get("integrity") != "ok" or cut)
        words.update(rv.get("gap_words", {}))

    store, runs, _ = verify_store(cfg, vkeys, select, on_verified=on_verified, say=say)
    if content and store["verdict"] != "verified":   # no read signs a content.accessed onto an edited store
        content = None
        if say:
            say(no_content(*failed))
    wanted = collections.defaultdict(list)   # a run's example decisions: one content read per run
    if not data:
        examples = [ex for g in rules.values() for ex in g["examples"]]
        for key, x in examples + list(hold_examples.values()):
            wanted[key].append(x)
    if work_content:
        for key, _, _, records in work_runs:
            wanted[key].extend(c["decision"] for c in _calls(records).values()
                               if c["decision"]["event"].get("data", {}).get("tool") in SHELL_TOOLS)
    if data_content:
        for key, _, _, records in work_runs:
            wanted[key].extend(_data_content_records(records))
    args = {}
    unread_reasons = {}
    if data_content and content is None:
        reason = next((note for note in notes
                       if note.startswith("content was requested, but ")),
                      "content was requested, but the content source could not be opened")
        unread_reasons.update((key, reason) for key, *_ in data_runs)
    for key, recs in wanted.items() if content else ():
        try:
            args.update({(key, s): a for s, a in content(key[1], recs).items()})
        except EvidenceAlert as x:   # the vault's content does not open its record: none of it is shown
            alert = f"CONTENT NOT SHOWN for run {key[1]}: {x}"
            alerts.append(alert)
            unread_reasons[key] = alert

    def example(key, x):
        e = x["event"]
        return {"run_id": key[1], "run_seq": e["run_seq"], "call": call_text(e["data"].get("tool"),
                                                                             None if data else
                                                                             args.get((key, e["run_seq"]))),
                # a sub-agent's call: its agent_id as the harness reported it
                **({"agent_id": e["agent_id"]} if e.get("agent_id", "main") != "main" else {})}
    for g in rules.values():
        shown = {}   # call text -> its example: the same call twice is shown once
        for key, x in g["examples"]:
            ex = example(key, x)
            shown.setdefault(ex["call"], ex)
        g["examples"] = list(shown.values())
    work = _work_done(work_runs, args if work_content else {}, prices, prices_source)   # not the examples' args
    ok = [x for x in runs if x["verdict"] == "verified"]   # a run that doesn't verify names no agent or identity
    result = {"window": {"since": _iso(since), "until": _iso(until)}, "source": view.store_name(cfg), "trust": note,
            "tenant": tenant, "store": store, "runs": runs,
            "by_agent": dict(sorted(collections.Counter(x["agent"] or "?" for x in ok).items(),
                                    key=lambda x: (-x[1], x[0]))),
            "by_identity": dict(collections.Counter(x["identity"] for x in ok if x["identity"]).most_common()),
            "calls": {"total": sum(totals["decisions"].values()), **{k: totals["decisions"][k] for k in DECISIONS}},
            "work": work,
            "holds": {"total": sum(totals["holds"].values()), "outcomes": dict(totals["holds"].most_common()),
                      "retries": totals["retries"]["n"],
                      "answered_by": dict(totals["answered"].most_common()),
                      "oversight": _oversight(totals["holds"], waits, until - max(since, first_ts or until)),
                      "longest_wait": max(({k: w[k] for k in ("seconds", "tool", "run_id")} for w in waits),
                                          key=lambda w: w["seconds"], default=None),
                      "examples": {o: example(*hold_examples[o]) for o, _ in totals["holds"].most_common()
                                   if o in hold_examples}},
            "rules": sorted(rules.values(), key=lambda g: (-g["count"], g["decision"], g["rule"], str(g["why"]))),
            "gaps": {"total": sum(totals["gaps"].values()), "by_kind": dict(totals["gaps"].most_common()),
                     "words": words},
            "outages": {k: outages[k] for k in ("windows", "events", "failed")},
            "notes": [f"{n:,} {'denied' if dec == 'deny' else 'flagged'} call{'s cite' if n != 1 else ' cites'} a "
                      "policy this report can't read (not shipped, not the --config policy, not kept readable in the "
                      "data dir's policies/), so none of their rules is placed as why: run it as the signer's user, or "
                      "pass the signer's --config" for dec, n in sorted(unread.items()) if n] + list(notes),
            "alerts": alerts, "label": view.OPERATOR_SIDE}
    if security:
        counted = not runs or bool(ok)
        policies = []
        readable = getattr(tr.reasons, "policies", {})
        for policy_hash, count in sorted(((h, n) for h, n in policy_calls.items() if h),
                                         key=lambda item: (-item[1], item[0])):
            policy = readable.get(policy_hash)
            name = policy.get("description") if isinstance(policy, dict) else None
            policies.append({"hash": policy_hash,
                             "name": name if isinstance(name, str) and name else None,
                             "calls": count, "runs": len(policy_runs[policy_hash]),
                             "readable": policy is not None})
        answerers = {kind: {} for kind in ("person", "self", "agent")}
        for wait in waits:
            counts = answerers[wait["by"]].setdefault(wait["approver"], {"approved": 0, "rejected": 0})
            counts["approved" if wait["approved"] else "rejected"] += 1
        result["security"] = {
            "counted": counted,
            "machine": {"source": "tracekit doctor on this machine, now; not from the signed records",
                        "read": False, "why": "not read", "verdict": None, "checks": []},
            "policies": policies if counted else None,
            "calls_without_policy_hash": policy_calls[None] if counted else None,
            "asks": {"total": result["holds"]["total"] if counted else None,
                     "answerers": answerers if counted else None,
                     "unanswered": result["holds"]["oversight"]["unanswered"] if counted else None},
            "observed_effects": {"runs": len(observed_runs) if counted else None,
                                 "verified_runs": len(ok)}}
    if merged:
        result["merged"] = _merged(merged, whole_runs, content, since, until, alerts)
    if data:
        result["data"] = _data_report(data_runs, args, data_content,
                                      unread_reasons,
                                      bool(content) and data_content,
                                      approved_retries_outside)
        result["data"]["not_listed"] = [x["run_id"] for x in runs if x["verdict"] != "verified"]
    return result


def _merged(opts, runs, content, since, until, alerts):
    """merged.measure over verified `runs` ([(key, records)]): each run's workspace effects are opened through
    `content` (one signed content.accessed per read), with their salts; a run whose content can't be read counts
    nothing."""
    opened = []
    for key, records in runs:
        effects = [x for x in records if x["event"]["type"] == "ext"
                   and (x["event"].get("data") or {}).get("name") == "workspace.effect"]
        salts, got = {}, {}
        if effects and content:
            try:
                got = content(key[1], effects, salts=salts)
            except EvidenceAlert as x:   # the vault's content does not open its record: nothing of the run counts
                alerts.append(f"CONTENT NOT SHOWN for run {key[1]}: {x}")
                got, salts = {}, {}
        opened.append({"run_id": key[1], "records": records, "opened": got, "salts": salts})
    from . import merged as merged_lines   # merged reads proof, which reads report
    out = merged_lines.measure(opts["cwd"], opts["branch"], since, until, opened, opts["forge"],
                               **({"api": opts["api"]} if opts.get("api") else {}))
    out["content_read"] = bool(content)
    return out


def _iso(secs):
    return (EPOCH + datetime.timedelta(seconds=secs)).strftime("%Y-%m-%dT%H:%M:%SZ")   # Windows: before 1970 too


def _when(iso):
    return local_time(iso, True) or iso[:10] + " " + iso[11:16] + " UTC"


def _wait(s):
    return f"{s // 3600}h {s % 3600 // 60}m" if s >= 3600 else f"{s // 60}m {s % 60}s" if s >= 60 else f"{s}s"


def _oversight_lines(o):
    """The oversight lines of the Holds section: what share of the holds a person answered and how fast."""
    pct = lambda n: f"{n:,} ({round(100 * n / o['total'])}%)"   # noqa: E731
    rate = f"{o['per_day']:g} holds a day" if o["per_day"] is not None else f"{o['total']:,} in {_wait(o['span_s'])}"
    out = [f"  oversight: {rate}; a person approved {pct(o['approved'])}, rejected {pct(o['rejected'])}; "
           f"{pct(o['unanswered'])} with no answer (expired, abandoned or still waiting)"]
    for key, label in (("self_answered", "the run's own user (which the agent can be: not a person's check)"),
                       ("agent_answered", "an agent approver (model output, not a person's check)")):
        c = o.get(key) or {}
        if c.get("approved") or c.get("rejected"):
            out.append(f"  answered by {label}: approved {c['approved']:,}, rejected {c['rejected']:,}")
    ag = o.get("agent_answered") or {}
    if o.get("by_agent") and not (ag.get("approved") or ag.get("rejected")):
        out.append(f"  answered by an agent approver {o['by_agent']:,} (model output, not a person's check)")
    if o["median_s"] is not None:
        out.append(f"  time from hold to a person's answer: median {_wait(round(o['median_s']))}, 90th percentile "
                   f"{_wait(round(o['p90_s']))}; {o['fast_approvals']:,} approval{'s' * (o['fast_approvals'] != 1)} "
                   f"answered in under {FAST_S}s (likely unread)")
    if o["approved"] >= UNREAD_HOLDS and not o["rejected"]:
        out.append(f"  A person approved {o['approved']:,} holds and rejected none, so approvals may not "
                   "be read. Run tracekit audit to find the calls that keep being held.")
    return out


def _days(seconds):
    """A window's length: in days, in hours below a day, in minutes below an hour and in seconds below a minute."""
    size, unit = next((s, u) for s, u in ((86400, "day"), (3600, "hour"), (60, "minute"), (1, "second"))
                      if seconds >= s or u == "second")
    n = round(seconds / size, 1)
    return f"{n:g} {unit}{'s' * (n != 1)}"


def _counts(counter):
    return ", ".join(f"{k} {n:,}" for k, n in counter.items())


def _work_files(row):
    files = row["files"]
    if not files["reported"]:
        return "none reported"
    parts = [f"{files[k]:,} {k}" for k in ("created", "modified", "deleted") if files[k]]
    if files["more"]:
        parts.append(f"{files['more']:,} more")
    if files["truncated"]:
        if not parts:
            return "the hook could not finish looking for file changes"
        parts.append("maybe more (the hook's look was cut short)")
    return ", ".join(parts) or "0 changed reported"


def _money(v):
    """A cost as the TIPS page writes one (tips._money): cents from 0.10, else two significant digits."""
    return f"{v:,.2f}" if v >= 0.1 else f"{v:.2g}"


def _work_tokens(row, currency=None, compact=False):
    missing = row.get("model_turns_without_usage", 0)
    if not row["tokens"]:
        if missing:
            return f"none recorded ({missing:,} model turn{'s' * (missing != 1)} without usage)"
        if row.get("model_turns", 0):
            turns = row["model_turns"]
            return f"none recorded ({turns:,} model turn{'s' * (turns != 1)} with zero token usage)"
        return "none recorded" if compact else "none recorded (no model.exchange in this window)"
    out = ("at least " if missing else "") + f"{row['tokens']:,} token{'s' * (row['tokens'] != 1)}"
    if currency and row["cost"] is not None:
        out += f"   cost: {currency} {_money(row['cost'])}"
    if currency and row["unpriced_tokens"]:
        out += f"   {row['unpriced_tokens']:,} tokens unpriced"
    if missing:
        out += f"   {missing:,} model turn{'s' * (missing != 1)} without usage"
    return out


def _work_prefix(row):
    return "at least " if row["shell_calls"]["read"] < row["shell_calls"]["total"] else ""


def _work_count_lines(row, indent="  ", compact=False):
    if row["shell_calls"]["total"] and not row["shell_calls"]["read"]:
        return [indent + "pushes, commits, tests and builds: not counted (no shell call's arguments read)"]
    prefix = _work_prefix(row)
    pushes, commits, tests, builds = row["pushes"], row["commits"], row["tests"], row["builds"]
    if compact:
        return [f"{indent}{prefix}{pushes['asked']:,} push{'es' * (pushes['asked'] != 1)} asked   "
                f"{prefix}{commits['asked']:,} commit{'s' * (commits['asked'] != 1)} asked/{prefix}{commits['made']:,} made   "
                f"{prefix}{tests['asked']:,} test{'s' * (tests['asked'] != 1)} asked/{prefix}{tests['ran']:,} ran   "
                f"{prefix}{builds['asked']:,} build{'s' * (builds['asked'] != 1)} asked/{prefix}{builds['ran']:,} ran"]
    return [f"{indent}{prefix}{pushes['asked']:,} push{'es' * (pushes['asked'] != 1)} asked, "
            f"{prefix}{pushes['ran']:,} ran ({prefix}{pushes['failed']:,} failed, {prefix}{pushes['denied']:,} denied)   "
            f"{prefix}{commits['asked']:,} commit{'s' * (commits['asked'] != 1)} asked, "
            f"{prefix}{commits['made']:,} made",
            f"{indent}{prefix}{tests['asked']:,} test{'s' * (tests['asked'] != 1)} asked, "
            f"{prefix}{tests['ran']:,} ran ({prefix}{tests['passed']:,} passed)   "
            f"{prefix}{builds['asked']:,} build{'s' * (builds['asked'] != 1)} asked, "
            f"{prefix}{builds['ran']:,} ran ({prefix}{builds['passed']:,} passed)"]


def _work_lines(work, content_read=False):
    """The default report's Work done section, without paths, commands or hosts."""
    out = ["Work done (from signed records; agents' calls and hooks' reports):",
           f"  file changes (hook's report, summed per call): {_work_files(work)}"
           + (" (no workspace.effect in window)" if not work["files"]["reported"] else "")]
    out += _work_count_lines(work)
    unread = work["shell_calls"]["total"] - work["shell_calls"]["read"]
    out += [f"  shell calls not {'read' if not content_read else 'readable'}: {unread:,}" +
            (" (pass --content)" if unread and not content_read else
             " (their arguments could not be read)" if unread else ""),
            f"  tokens: {_work_tokens(work, work['currency'])}"]
    if work["tokens"] and not work["prices"]:
        out.append("  tokens only: pass --prices FILE for cost")
    for title, table in (("by agent", work["by_agent"]), ("by identity", work["by_identity"])):
        out.append(f"  {title}:" + ("" if table else " no verified run in this window"))
        for name, row in table.items():
            out.append(f"    {middle(name, 64, '…')}")
            out.append(f"      files: {_work_files(row)}")
            out += _work_count_lines(row, "      ", compact=True)
            out.append(f"      tokens: {_work_tokens(row, work['currency'], compact=True)}")
    out += ["  Limit: counted from command text: work inside scripts or aliases isn't seen; a test",
            "  runner invoked there isn't counted, and a shell line the parser can't read counts nothing."]
    return out


def _who(agents, ok, capitalize=True):
    """(subject phrase, pronoun) for the opening sentence from verified-run `agents` counts."""
    names = list(agents)
    disp = [("another agent" if agents[n] == 1 else "other agents") if n in ("?", "other") else n for n in names]
    if len(names) == 1:
        who = disp[0].capitalize() if capitalize and names[0] in ("?", "other") else disp[0]
        return who, "It" if names[0] not in ("?", "other") or ok == 1 else "They"
    who = f"{', '.join(disp[:-1])} and {disp[-1]}" if len(names) <= 3 \
        else f"{disp[0]}, {disp[1]} and {len(names) - 2:,} others"
    if capitalize and names[0] in ("?", "other"):
        who = who[0].upper() + who[1:]
    return who, "They"


def _answered(holds):
    """How many holds a person answered (`oversight`: neither self-answered nor an agent approver's)."""
    o = holds.get("oversight") or {}
    return o.get("approved", 0) + o.get("rejected", 0)


# Every outcome label `view.review` writes into `holds["outcomes"]`, grouped by whether the call ran, is waiting, or did not run.
_HOLD_KINDS = {
    view.OUTCOMES["approval.consumed"]: "ran",
    view.OPEN: "waiting",
    view.ANSWERS["approve"]: "waiting",
    **{view.OUTCOMES[k]: "not_run" for k in (
        "approval.expired", "approval.abandoned", "approval.refused", "approval.binding_mismatch", "approval.revoked")},
    **{view.ANSWERS[k]: "not_run" for k in ("reject", "timeout", "self_approval_refused")},
    "not answered": "not_run",
}
_ANYWAY_SUFFIX = " · ran anyway"
_ANYWAY_WHY = {
    view.ANSWERS["reject"]: ("after it was rejected", "after they were rejected"),
    view.OUTCOMES["approval.expired"]: ("after it expired", "after they expired"),
    view.OUTCOMES["approval.revoked"]: ("after it was revoked", "after they were revoked"),
    view.OUTCOMES["approval.refused"]: ("after it was refused", "after they were refused"),
    view.OUTCOMES["approval.binding_mismatch"]: ("after its arguments changed", "after their arguments changed"),
    view.OUTCOMES["approval.abandoned"]: ("after it was abandoned", "after they were abandoned"),
    view.ANSWERS["timeout"]: ("after it timed out", "after they timed out"),
    view.ANSWERS["self_approval_refused"]: ("after self-approval was refused", "after self-approval was refused"),
    "not answered": ("with no answer", "with no answer"),
}


def _who_answered(who, counts):
    app, rej = counts.get("approved", 0), counts.get("rejected", 0)
    if app and rej:
        return f"{who} approved {app:,} and rejected {rej:,}"
    return f"{who} approved {app:,}" if app else f"{who} rejected {rej:,}" if rej else ""


def _held_sentence(holds, pron):
    """Plain sentence for holds, who answered (including self and agent), and what ran, plus whether any are blocked."""
    asked = holds["total"]
    if not asked:
        return "No calls needed approval.", False
    answered = _answered(holds)
    verb = "was" if pron == "It" else "were"
    ans = f"{answered:,}" if answered else "none"
    clauses = [f"{pron} {verb} asked {asked:,} time{'s' * (asked != 1)}, and you answered {ans}"]
    o = holds.get("oversight") or {}
    ag = _who_answered("an agent approver", o.get("agent_answered") or {}) or (
        f"an agent approver answered {o['by_agent']:,}" if o.get("by_agent") else "")
    extra = [x for x in (_who_answered("the run's own user", o.get("self_answered") or {}), ag) if x]
    if extra:
        clauses.append(" and ".join(extra))
    outcomes = holds.get("outcomes") or {}
    ran = waiting = not_run = 0
    anyway = []
    for k, n in outcomes.items():
        if k.endswith(_ANYWAY_SUFFIX):
            anyway.append((n, k[:-len(_ANYWAY_SUFFIX)]))
        elif (k.startswith("allowed by you in ") and k.endswith(" (the app's word)")) or _HOLD_KINDS.get(k) == "ran":
            ran += n
        elif _HOLD_KINDS.get(k) == "waiting":
            waiting += n
        else:
            not_run += n
    if outcomes:
        anyway_bits = []
        for n, base in anyway:
            sg, pl = _ANYWAY_WHY.get(base, ("without approval", "without approval"))
            anyway_bits.append(f"{n:,} ran anyway {sg if n == 1 else pl}")
        if not anyway_bits and ran and not not_run and not waiting:
            out_phrase = "it ran" if asked == 1 else "both ran" if asked == 2 else f"all {ran:,} ran"
        elif not anyway_bits and not_run and not ran and not waiting:
            out_phrase = "it did not run" if asked == 1 else "none ran"
        elif not anyway_bits and waiting and not ran and not not_run:
            out_phrase = "still waiting" if asked == 1 else f"{waiting:,} still waiting"
        elif len(anyway_bits) == 1 and asked == 1 and not ran and not not_run and not waiting:
            sg, _ = _ANYWAY_WHY.get(anyway[0][1], ("without approval", "without approval"))
            out_phrase = f"it ran anyway {sg}"
        else:
            bits = ([f"{ran:,} ran"] if ran else []) + anyway_bits + \
                ([f"{not_run:,} did not run"] if not_run else []) + ([f"{waiting:,} still waiting"] if waiting else [])
            out_phrase = f"{', '.join(bits[:-1])} and {bits[-1]}" if len(bits) > 1 else bits[0]
        clauses.append(out_phrase)
    return "; ".join(clauses) + ".", bool(not_run or waiting)


def _verif_lead(runs, ok, store_bad, share_mode):
    """Lead sentence naming a store or per-run verification issue upfront (`None` when all runs and store verify)."""
    total = len(runs)
    store_msg = "The store failed verification against its checkpoint" if store_bad else ""
    if ok == total:
        return f"{store_msg}." if store_msg else None
    bad = total - ok
    run_w = "run" if total == 1 else "runs"
    if share_mode:
        issue = f"{bad:,} of {total:,} {run_w} did not check out"
    else:
        failed = sum(x["verdict"] == "failed" for x in runs)
        error = sum(x["verdict"] == "error" for x in runs)
        pending = sum(x["verdict"] == "pending" for x in runs)
        kinds = ((failed, "failed verification", "failed verification"),
                 (error, "was not checked", "were not checked"),
                 (pending, "is pending checkpoint", "are pending checkpoint"))
        active = [(c, sg, pl) for c, sg, pl in kinds if c]
        if len(active) == 1 and active[0][0] == bad:
            c, sg, pl = active[0]
            issue = f"{c:,} of {total:,} {run_w} {sg if c == 1 else pl}"
        else:
            parts = ([f"{failed:,} failed verification"] if failed else []) + \
                ([f"{error:,} not checked"] if error else []) + ([f"{pending:,} pending checkpoint"] if pending else [])
            detail = f" ({', '.join(parts)})" if parts else ""
            issue = f"{bad:,} of {total:,} {run_w} did not check out{detail}"
    return f"{store_msg}; {issue}." if store_msg else f"{issue}."


def _opening(rep, agents, share_mode=False):
    """Plain-sentence opening built from the report's counts (`agents`: raw `by_agent` or `--share`-sanitized)."""
    w, runs, calls, holds = rep["window"], rep["runs"], rep["calls"], rep["holds"]
    span = f"over {_days(when(w['until']) - when(w['since']))}"
    store_bad = rep["store"]["verdict"] != "verified"
    newer = rep["store"].get("newer", 0)
    out_failed = (rep.get("outages") or {}).get("failed", 0)
    total_runs = len(runs)
    ok = sum(x["verdict"] == "verified" for x in runs)
    open_runs = sum(x["verdict"] == "verified" and x.get("state") not in ("final", None) for x in runs)
    leads = [x for x in (
        _verif_lead(runs, ok, store_bad, share_mode),
        (("1 record is" if newer == 1 else f"{newer:,} records are")
         + " newer than the last checkpoint and not counted yet.") if newer else None,
        ("1 signer outage account failed its integrity check." if out_failed == 1
         else f"{out_failed:,} signer outage accounts failed their integrity check.") if out_failed else None,
    ) if x]
    if not total_runs:
        return " ".join([*leads, f"No runs were recorded {span}."]) if leads else f"No runs were recorded {span}. The store checks out."
    if not ok:
        return " ".join([*leads, f"No verified runs {span}."])
    prefix = "" if ok == total_runs else ("The one that checks out: " if ok == 1 else f"The {ok:,} that check out: ")
    who, pron = _who(agents, ok, capitalize=not prefix)
    runs_s = f"{prefix}{who} ran {ok:,} run{'s' * (ok != 1)} and {calls['total']:,} call{'s' * (calls['total'] != 1)} {span}."
    held, any_blocked = _held_sentence(holds, pron)
    denied = calls["deny"]
    if any_blocked:
        stopped = "Tracekit denied no other calls." if not denied else f"Tracekit denied {denied:,} call{'s' * (denied != 1)}."
    else:
        stopped = "Tracekit stopped no calls." if not denied else f"Tracekit stopped {denied:,} call{'s' * (denied != 1)}."
    g = rep["gaps"]["total"]
    gap_s = f"{g:,} gap{'s' * (g != 1)} noted (something may be missing)" if g else ""
    tail = ([f"{gap_s}."] if gap_s else []) if leads else [f"The record of every run checks out{f', with {gap_s}' if gap_s else ''}."]
    if open_runs:
        tail.append("1 run is still going." if open_runs == 1 else f"{open_runs:,} runs are still going.")
    return " ".join([*leads, runs_s, held, stopped, *tail])


def _integrity_lines(rep, heading="Integrity"):
    """The default and security pages' shared account of store and run verification."""
    runs, store = rep["runs"], rep["store"]
    ok = [x for x in runs if x["verdict"] == "verified"]
    no_runs = heading == "Runs that verify" and not runs
    security_heading = heading == "Runs that verify"
    out = [f"{heading}: " + ("the store FAILED; " if store["verdict"] != "verified" else "")
           + ("no runs were recorded" if no_runs else
              f"{len(ok)} of {len(runs)}" if security_heading else f"{len(ok)} of {len(runs)} runs verify")
           + (f" (assurance: {', '.join(sorted({x['detail'] for x in ok}))})" if ok else "")]
    if store["verdict"] != "verified":
        out.append(f"  {'FAILED':8} the store: {store['detail']}")
    for x in runs:
        where = f", tenant {x['tenant']}" if x["run_id"] == SIGNER_RUN[1] or \
            rep["tenant"] not in (None, x["tenant"]) else ""
        if x["verdict"] != "verified":
            out.append(f"  {x['verdict'].upper():8} run {x['run_id']}{where} ({x['agent'] or '?'}): {x['detail']}")
        elif x["state"] != "final":
            out.append(f"  {'open':8} run {x['run_id']} ({x['agent'] or '?'}): verified to its latest checkpoint")
    if len(ok) < len(runs):
        out.append("  a run that doesn't verify is listed, not counted")
    if store["newer"]:
        out.append(f"  not counted yet: {store['newer']:,} record{'s' * (store['newer'] != 1)} in the store newer "
                   "than the latest checkpoint")
    out += [f"  {alert}" for alert in rep["alerts"]]
    return out


def _operator_lines(rep, config=None, data_dir=None, security=False):
    """The operator-summary footer shared by both text pages."""
    where = store_flags(config, data_dir)
    intro = ("This is an operator summary, not evidence. To hand evidence to someone, export a run (its full id is "
             "in `tracekit report --json`, runs[].run_id) and a trust file that pins the signer's log key:" if security
             else "This is an operator summary, not evidence. To hand evidence to someone, export the run (a full "
                  "run id from above) and a trust file that pins the signer's log key:")
    ending = (["They check the key in trust.json against their own copy of it, then:",
               "  tracekit verify run.tkb --trust trust.json"] if security else
              ["They check the key in trust.json against their own copy of it, then: tracekit verify run.tkb --trust "
               "trust.json"])
    return [intro,
            f"  tracekit export --v2{where}" +
            (f" --tenant {shlex.quote(rep['tenant'])}" if rep["tenant"] else "") + " --run <run id> -o run.tkb",
            f"  tracekit signer trust{where} -o trust.json",
            *ending]


def machine_security(config=None, data_dir=None):
    """The unsigned doctor snapshot, or why it must be taken on another machine."""
    source = "tracekit doctor on this machine, now; not from the signed records"
    if config or data_dir:
        return {"source": source, "read": False,
                "why": ("this store was given with --config/--data-dir, so this machine may not be the one that "
                        "recorded it: run `tracekit doctor` where the signer runs"),
                "verdict": None, "checks": []}
    try:
        from . import doctor
        checks = doctor.collect()
        return {"source": source, "read": True, "why": None, "verdict": doctor.verdict(checks),
                "checks": [{k: row.get(k, "") for k in ("id", "status", "detail", "fix")} for row in checks]}
    except Exception as exc:
        return {"source": source, "read": False, "why": type(exc).__name__, "verdict": None, "checks": []}


def _security_answerers(asks, lead=False):
    out = []
    labels = {"person": "a person", "self": "the run's own user", "agent": "an agent approver (model output)"}
    answerers = asks["answerers"] or {}
    for kind in ("person", "self", "agent"):
        if lead:
            count = sum(sum(counts.values()) for counts in answerers.get(kind, {}).values())
            if count:
                out.append(f"{count:,} by {labels[kind]}")
            continue
        for identity, counts in answerers.get(kind, {}).items():
            who = middle(identity, 38, "…")
            if kind == "self":
                out.append(f"  answered by {who}, the run's own user: approved {counts['approved']:,}, rejected "
                           f"{counts['rejected']:,} (not a person's check)")
            else:
                out.append(f"  answered by {who}, {labels[kind]}: approved {counts['approved']:,}, rejected "
                           f"{counts['rejected']:,}")
    if asks["unanswered"]:
        out.append(f"{asks['unanswered']:,} unanswered" if lead else f"  unanswered: {asks['unanswered']:,}")
    return out


def _wrapped(lines, whole=()):
    """Wrap terminal prose to 80 columns, leaving copyable paths and commands intact."""
    out = []
    for line in lines:
        if line in whole or line.startswith(("Source: ", "  tracekit export ", "  tracekit signer trust ",
                                             "  tracekit verify ")):
            out.append(line)
            continue
        indent = line[:len(line) - len(line.lstrip())]
        out.extend(textwrap.wrap(line, width=80, subsequent_indent=indent, break_long_words=True,
                                 break_on_hyphens=False, replace_whitespace=False) or [""])
    return out


def _middle_escaped(value, width, mark="…"):
    """Escape and middle-cut text without cutting one displayed escape sequence."""
    pieces = [_escaped(char) for char in str(value)]
    if sum(map(len, pieces)) <= width:
        return "".join(pieces)
    keep = width - len(mark)
    left, right = [], []
    left_width = (keep + 1) // 2
    used = 0
    for piece in pieces:
        if used + len(piece) > left_width:
            break
        left.append(piece)
        used += len(piece)
    remaining = keep - used
    used = 0
    for piece in reversed(pieces[len(left):]):
        if used + len(piece) > remaining:
            break
        right.append(piece)
        used += len(piece)
    return "".join(left) + mark + "".join(reversed(right))


def _data_run_header(row):
    """A run header whose untrusted agent and identity fit an 80-column terminal."""
    agent = str(row.get("agent") or "?")
    identity = str(row.get("identity") or "?")
    agent_length = len(_escaped(agent))
    identity_length = len(_escaped(identity))
    minimum_agent = min(agent_length, 12)
    fixed_text = f"run {row['run']}  "
    fixed_length = len(_escaped(fixed_text))
    minimum_fixed = min(fixed_length, 12)
    identity_reserved = min(identity_length,
                            max(1, 80 - minimum_agent - 2 - minimum_fixed))
    fixed = _middle_escaped(
        fixed_text, min(fixed_length, max(1, 80 - minimum_agent - 2 - identity_reserved)))
    left = 80 - len(fixed)
    identity_width = min(identity_length, max(1, left - minimum_agent - 2))
    agent_width = min(24, agent_length, max(1, left - identity_width - 2))
    identity_width = max(1, left - agent_width - 2)
    return fixed + _middle_escaped(agent, agent_width) + "  " + \
        _middle_escaped(identity, identity_width)


def _name_suffix(name):
    """Plain text for every distinct outcome of one private path or host."""
    outcomes = name["outcomes"]
    if outcomes == ["ran"]:
        return ""
    bits = ["ran" if outcome == "ran" else f"asked, {outcome}"
            for outcome in outcomes]
    return f" ({'; '.join(bits)})"


def _name_lines(value, name):
    """Keep a private name whole, moving its outcome below it when together they exceed 80 columns."""
    line = f"    {value}"
    suffix = _name_suffix(name)
    if not suffix or len(_escaped(line + suffix)) <= 80:
        return [line + suffix]
    return [line, f"      {suffix.lstrip()}"]


def _seen_count(row):
    """A host count with what was counted, never a bare number."""
    count, unit = row["count"], row["unit"]
    singular = "connection" if unit == "connections" else "report"
    return f"{count:,} {singular if count == 1 else unit}"


def data_text(rep):
    """The shareable --data page: paths and hosts, never file contents or command arguments."""
    w, data = rep["window"], rep["data"]
    ok = len(data["runs"])
    out = ["Data touched and sent (paths and hosts as recorded; never contents or command arguments):",
           f"Window: {_when(w['since'])} to {_when(w['until'])}",
           f"Source: {rep['source']}" + (f" (tenant {rep['tenant']})" if rep["tenant"] else ""),
           f"{len(rep['runs']):,} run{'s' * (len(rep['runs']) != 1)}; {ok:,} verify"]
    whole = []
    if not rep["runs"]:
        out += ["", "No runs were recorded in this window."]
    elif not ok:
        out += ["", "No run verifies, so nothing here is counted."]
    for row in data["runs"]:
        out += ["", _data_run_header(row)]
        files = row["files_changed"]
        if not files["reported"]:
            out.append("  files changed (hook's report): none reported")
        elif files["changes"] is None:
            out.append(f"  files changed (hook's report): {files['count']:,} change"
                       f"{'s' * (files['count'] != 1)} reported; names kept "
                       "privately (pass --content with the dev store or "
                       "--data-dir to read them)")
        elif not files["changes"] and not files["unread"] and \
                not files["more"] and not files["truncated"]:
            out.append("  files changed (hook's report): none reported")
        else:
            out.append("  files changed (hook's report):")
            for change in files["changes"]:
                line = f"    {change['op']} {change['path']}"
                out.append(line)
                whole.append(line)
        if files["changes"] is not None and files["unread"]:
            out.append(f"    {files['unread']:,} not read: {files['why']}")
        if files["more"]:
            out.append(f"    and {files['more']:,} more the hook did not list")
        if files["truncated"]:
            out.append("    the hook cut its list short")

        paths = row["paths_named"]
        label = "  paths the agent's file tools named (asked, not seen):"
        if not paths["calls"]:
            out.append(label + " none (this run used no file tool)")
        elif paths["names"] is None:
            out.append(label + f" {paths['calls']:,} call{'s' * (paths['calls'] != 1)} named paths: names kept "
                       "privately (pass --content with the dev store or --data-dir to read them)")
        elif not paths["names"]:
            out.append(label + " none named")
        else:
            out.append(label)
            for name in paths["names"]:
                lines = _name_lines(name["path"], name)
                out.extend(lines)
                whole.append(lines[0])
        if paths["names"] is not None and paths["unread"]:
            out.append(f"    {paths['unread']:,} not read: {paths['why']}")

        seen = row["hosts_seen"]
        coverage = seen.get("coverage", "observed" if seen["observed"] else "none")
        if coverage == "lost":
            out.append("  hosts seen: observer lost during the run: hosts listed "
                       "may be incomplete")
        elif coverage == "reported":
            out.append(f"  hosts seen (reported by {seen['reported_by']}; coverage not confirmed):")
        elif coverage == "observer_uncovered":
            out.append("  hosts seen (reported by an egress observer that did not cover this run):")
        elif coverage == "open":
            note = ("coverage is not known yet (no final record for this run in what was checked; "
                    "the run may still be open)")
            out.append((f"  hosts seen (reported by {seen['reported_by']}; {note}):"
                        if seen["hosts"] else f"  hosts seen: {note}"))
        elif coverage == "unrecorded":
            note = "coverage was not recorded when this run was finalized"
            out.append((f"  hosts seen (reported by {seen['reported_by']}; {note}):"
                        if seen["hosts"] else f"  hosts seen: {note}"))
        elif coverage == "none":
            out.append("  hosts seen: not observed (the run's final record names no egress observer or sensor "
                       "coverage)")
        elif not seen["hosts"]:
            out.append("  hosts seen: none observed (an egress observer covered this run)")
        else:
            out.append("  hosts seen:")
        if seen["hosts"]:
            for item in seen["hosts"]:
                line = f"    {item['host']} ({_seen_count(item)})"
                out.append(line)
                whole.append(line)

        hosts = row["hosts_named"]
        label = "  hosts the agent's fetch tools named (asked, not seen):"
        if not hosts["calls"]:
            out.append(label + " none (this run used no fetch tool)")
        elif hosts["names"] is None:
            out.append(label + f" {hosts['calls']:,} fetch call{'s' * (hosts['calls'] != 1)}; hosts kept "
                       "privately (pass --content with the dev store or --data-dir to read them)")
        elif not hosts["names"]:
            out.append(label + " none named")
        else:
            out.append(label)
            for name in hosts["names"]:
                value = name["host"] or "a URL with no readable host"
                lines = _name_lines(value, name)
                out.extend(lines)
                whole.append(lines[0])
        if hosts["names"] is not None and hosts["unread"]:
            out.append(f"    {hosts['unread']:,} not read: {hosts['why']}")
        omitted = row["unlisted_calls"]
        if omitted["shell_calls"] or omitted["other_calls"]:
            out.append(f"  not listed from this run: {omitted['shell_calls']:,} shell call"
                       f"{'s' * (omitted['shell_calls'] != 1)} and {omitted['other_calls']:,} other tool call"
                       f"{'s' * (omitted['other_calls'] != 1)} (MCP and other non-file, non-fetch tools); "
                       "their paths and hosts were not read")

    out += [f"Note: {note}" for note in rep["notes"]]
    out += ["", *_integrity_lines(rep)]
    out += ["", "Not listed: paths and hosts named by shell commands, MCP calls and other non-file, non-fetch tools; "
            "files a run read without a file tool."]
    escaped = [_escaped(line) for line in out]
    whole_escaped = {_escaped(line) for line in whole}
    return "\n".join(_wrapped(escaped, whole_escaped))


def security_text(rep, config=None, data_dir=None):
    """The two-minute page for a security reviewer, from the report's single store pass."""
    w, sec = rep["window"], rep["security"]
    runs, calls, holds, gaps = rep["runs"], rep["calls"], rep["holds"], rep["gaps"]
    ok = sum(x["verdict"] == "verified" for x in runs)
    scope = (f"the {ok:,} run that verifies" if ok == 1 else f"the {ok:,} runs that verify") \
        if 0 < ok < len(runs) else None
    issue = _verif_lead(runs, ok, rep["store"]["verdict"] != "verified", False)
    if not runs:
        lead = "In short: " + ((issue + " ") if issue else "") + "No runs were recorded in this window."
    elif not ok:
        lead = "In short: " + ((issue.rstrip(".") + "; ") if issue else "") + \
            "no run verifies, so nothing here is counted."
    else:
        answers = _security_answerers(sec["asks"], lead=True)
        ask_count, denied, gap_count = holds["total"], calls["deny"], gaps["total"]
        asks = f"{ask_count:,} ask{'s' * (ask_count != 1)}" + \
            (f" ({', '.join(answers)})" if answers else "")
        facts = (f"{ok:,} of {len(runs):,} runs verify; " + (f"in {scope}: " if scope else "") +
                 f"{denied:,} call{'s' * (denied != 1)} denied, {asks}, "
                 f"{gap_count:,} gap{'s' * (gap_count != 1)}.")
        lead = "In short: " + ((issue + " ") if issue else "") + facts
    out = [f"For a security reviewer: {_when(w['since'])} to {_when(w['until'])}",
           f"Source: {rep['source']}" + (f" (tenant {rep['tenant']})" if rep["tenant"] else ""), "", lead, ""]

    machine = sec["machine"]
    out.append("This machine (tracekit doctor, now; not from the records):")
    if not machine["read"]:
        why = machine["why"]
        if ": run `tracekit doctor` where the signer runs" in why:
            reason, advice = why.rsplit(": ", 1)
            out += [f"  not read: {reason}:", f"  {advice}"]
        else:
            out.append(f"  not read: {why}")
    else:
        checks = machine["checks"]
        warn = sum(x["status"] == "warn" for x in checks)
        fail = sum(x["status"] == "fail" for x in checks)
        out += [f"  {machine['verdict']}", f"  {len(checks)} checks; {warn} warn, {fail} fail"]
        shown = [x for x in checks if x["id"] == "D-HOOKS-PRESENT" or
                 ("HOOK" in x["id"] and x["id"].endswith("-PRESENT")) or x["status"] in ("warn", "fail")]
        seen = set()
        for row in shown:
            if row["id"] not in seen:
                out.append(f"  {row['detail']} ({row['id']})")
                seen.add(row["id"])

    policy_heading = (f"Policy in force (in {scope}; from the decisions in this window):" if scope else
                      "Policy in force (from the decisions in this window):")
    out += ["", policy_heading]
    policies = sec["policies"]
    if not sec["counted"]:
        out.append("  not counted: no run verifies")
    elif not policies and not sec["calls_without_policy_hash"]:
        out.append("  none recorded")
    for policy in (policies if sec["counted"] else ()):
        name = policy["name"] or ("a policy with no description" if policy["readable"] else
                                  "a policy this report can't read (run as the signer's user or pass --config)")
        all_calls = len(policies) == 1 and not sec["calls_without_policy_hash"] and policy["calls"] == calls["total"]
        call_word = "call" if policy["calls"] == 1 else "calls"
        run_word = "run" if policy["runs"] == 1 else "runs"
        decided = (f"decided all {policy['calls']:,} {call_word} in {policy['runs']:,} {run_word}" if all_calls else
                   f"decided {policy['calls']:,} {call_word} in {policy['runs']:,} {run_word}")
        out.append(f"  {name}, {_short_hash(policy['hash'])}   {decided}")
    if sec["counted"] and sec["calls_without_policy_hash"]:
        missing = sec["calls_without_policy_hash"]
        out.append(f"  {missing:,} call{'s' * (missing != 1)} with no policy hash recorded")

    asks_heading = f"Asks in {scope}" if scope else "Asks"
    out += ["", f"{asks_heading}: {holds['total']:,}" if sec["counted"] else "Asks: not counted"]
    if sec["counted"]:
        out += _security_answerers(sec["asks"]) or ["  none"]

    out += ["", f"Denies by rule{' in ' + scope if scope else ''}:"]
    denied = [g for g in rep["rules"] if g["decision"] == "deny" and g["why"]]
    if not sec["counted"]:
        out.append("  not counted: no run verifies")
    else:
        out += [f"  {g['rule']}  {g['count']:,}  {g['reason']}".rstrip() for g in denied] or ["  none"]
    apart = [("also matched", False), ("not placed", None)]
    for label, why in (apart if sec["counted"] else ()):
        counts = {g["rule"]: g["count"] for g in rep["rules"] if g["decision"] == "deny" and g["why"] is why}
        if counts:
            out.append(f"  {label}: {_counts(counts)}")
    out += [f"Note: {note}" for note in rep["notes"]]

    out += ["", f"Gaps by kind{' in ' + scope if scope else ''}:"]
    if not sec["counted"]:
        out.append("  not counted: no run verifies")
    else:
        out += [f"  {kind} {count:,}: {gaps['words'].get(kind, kind)}"
                for kind, count in gaps["by_kind"].items()] or ["  none"]
    if sec["counted"] and rep["outages"]["windows"]:
        outage = rep["outages"]
        out.append(f"  Signer outages: {outage['windows']:,}, {outage['events']:,} event"
                   f"{'s' * (outage['events'] != 1)} in the hooks' accounts" +
                   (f" ({outage['failed']:,} failed its integrity check)" if outage["failed"] else ""))

    out += ["", *_integrity_lines(rep, "Runs that verify"), "", "Not covered here:",
            "  calls no installed hook, SDK, gateway or other integration captured, and anything a run did outside "
            "its calls"]
    effects = sec["observed_effects"]
    if effects["verified_runs"]:
        if effects["runs"]:
            out.append(f"  an egress observer or kernel sensor reported in {effects['runs']:,} of "
                       f"{effects['verified_runs']:,} runs")
        else:
            out.append("  no egress observer or kernel sensor reported in these runs")
    else:
        out.append("  egress observer or kernel sensor coverage was not observed: there are no verified runs")
    out += ["", *_operator_lines(rep, config, data_dir, security=True)]
    return "\n".join(_wrapped([_escaped(line) for line in out]))


def _short_hash(value):
    prefix, digest = ("sha256:", value[7:]) if value.startswith("sha256:") else ("", value)
    return prefix + (digest[:12] + "…" if len(digest) > 12 else digest)


def text(rep, config=None, data_dir=None, work_content=False):
    """The report as plain text: a terminal's or an email's. `config`, `data_dir`: the store's, as the report was given
    it, for the command that exports a run."""
    w, runs, calls, holds, gaps = rep["window"], rep["runs"], rep["calls"], rep["holds"], rep["gaps"]
    ok = [x for x in runs if x["verdict"] == "verified"]
    out = [f"Tracekit report: {_when(w['since'])} to {_when(w['until'])}",
           f"Source: {rep['source']}" + (f" (tenant {rep['tenant']})" if rep["tenant"] else ""), "",
           _opening(rep, rep["by_agent"]), "",
           f"Runs: {len(runs)}" + (f"   by agent{'' if len(ok) == len(runs) else f' (the {len(ok)} that verify)'}: "
                                   f"{_counts(rep['by_agent'])}" if ok else "")]
    if rep["by_identity"]:
        out.append(f"  by identity: {_counts(rep['by_identity'])}")
    out += ["", f"Tool calls: {calls['total']:,}   " + _counts({k: calls[k] for k in DECISIONS})]
    out += ["", *_work_lines(rep.get("work") or _work_done([], {}), work_content)]
    if holds["total"]:
        out += ["", f"Holds (calls held for a person): {holds['total']:,}   {_counts(holds['outcomes'])}"]
        if holds["retries"]:   # the asks that are no hold of their own
            out.append(f"  and {holds['retries']:,} of the agent's retries of a held call, under its approval: counted "
                       "with it")
        if holds["answered_by"]:
            out.append(f"  answered by: {_counts(holds['answered_by'])}")
        if holds["longest_wait"]:
            lw = holds["longest_wait"]
            out.append(f"  longest wait for an answer: {_wait(lw['seconds'])} ({lw['tool']}, run {lw['run_id']})")
        out += _oversight_lines(holds["oversight"])
        out += [f"  e.g. {o}: {x['call']}  ({_where(x)})" for o, x in holds["examples"].items()]
    for dec, title in (("deny", "Denied"), ("flag", "Flagged")):
        mine, flags = [g for g in rep["rules"] if g["decision"] == dec and g["why"]], dec == "flag"
        apart = [(f"also matched (not why it was {title.lower()})", False),
                 ("not placed (engine checks, which may be why, and rules of a policy this report can't read)", None)]
        if any(g["decision"] == dec for g in rep["rules"]):
            out += ["", f"{title} calls ({calls[dec]:,}), by rule (one call can match several rules):"]
            for g in mine[:FLAGS_SHOWN] if flags else mine:   # flags are many: the most frequent, one example each
                out.append(f"  {g['rule']}  {g['count']:,}  {g['reason']}".rstrip())
                out += [f"      e.g. {x['call']}  ({_where(x)})" for x in g["examples"][:1 if flags else None]]
            if flags and mine[FLAGS_SHOWN:]:
                out.append(f"  and {len(mine) - FLAGS_SHOWN} more flag rules (--json lists every rule)")
            for label, why in apart:
                them = {g["rule"]: g["count"] for g in rep["rules"] if g["decision"] == dec and g["why"] is why}
                if them:
                    out.append(f"  {label}: {_counts(them)}")
    if rep["notes"]:
        out += ["", *(f"Note: {n}" for n in rep["notes"])]
    if gaps["total"]:
        out += ["", f"Gaps (signed records that something may be missing): {gaps['total']:,}"]
        out += [f"  {k} {n:,}: {gaps['words'].get(k, k)}" for k, n in gaps["by_kind"].items()]
        most = sorted((x for x in runs if x["gaps"]), key=lambda x: -x["gaps"])[:TOP_GAPS]
        out.append("  most: " + ", ".join(f"run {x['run_id']} ({x['agent'] or '?'}) {x['gaps']:,}" for x in most))
    if rep["outages"]["windows"]:
        o = rep["outages"]
        out += ["", f"Signer outages: {o['windows']:,}, {o['events']:,} event{'s' * (o['events'] != 1)} in the hooks' "
                f"accounts" + (f" ({o['failed']:,} failed its integrity check)" if o["failed"] else "")]
    if rep.get("merged"):
        from . import merged as merged_lines
        out += merged_lines.text(rep["merged"], work_content)
    out += ["", *_integrity_lines(rep), "", *_operator_lines(rep, config, data_dir)]
    return "\n".join(_escaped(line) for line in out)


def tracekit_rules():
    """The rule ids Tracekit itself gives a decision: its shipped packs' rules and detections, and the engine's
    checks."""
    packs = glob.glob(os.path.join(os.path.dirname(policy_compile.__file__), "packs", "*.yaml"))
    return {r["id"] for p in packs for pol in [policy_compile.build(p)[0]]
            for sec in policy_compile.SECTIONS + policy_compile.DETECT for r in pol.get(sec, [])
            if isinstance(r, dict) and "id" in r} | policy_compile.RESERVED_IDS | set(view.ENGINE_RULES)


# the ids the signer gives a consume it refuses (service.py, approval_consume): a refusal, or the approval's state
APPROVAL_RULES = {f"TK-APPROVAL-{s}" for s in ("CONSUMED", "EXPIRED", "MISMATCH", "REJECTED", "REQUESTED", "REQUIRED",
                                              "UNBOUND", "VETO")}


# a dev signer's every approval is the run's own user's (self-approved), so the column names both
HOLDS_BY_RULE = "Holds by rule: held, approved (by a person or the run's own user), rejected or expired:"


def _shared(rid, ours):
    """A rule id as --share prints it: Tracekit's own (`ours`, tracekit_rules), the signer's or "no rule" as it is,
    any other as "custom rule"."""
    return rid if rid in ours or rid in APPROVAL_RULES or rid == "no rule" else "custom rule"


def share_rules(counts):
    """--share's rule lines (report's and audit's) of `counts`, {(decision, rule id, why): calls}, `why` as _tally's:
    the denies, then the holds and the flags, most first, the rules that only also matched after the others. A rule id
    that isn't Tracekit's own (tracekit_rules, or the signer's TK-APPROVAL-...), which a policy's author chose, is
    counted as "custom rule", one count for all of them; "no rule" (a decision no rule named, _tally's) stays."""
    ours, shown = tracekit_rules(), collections.Counter()
    for (dec, rid, why), n in counts.items():
        shown[dec, _shared(rid, ours), why] += n
    tag = {True: "", False: " (also matched, not why)", None: " (not placed)"}
    return [f"  {dec} {rid} {n:,}{tag[why]}" for (dec, rid, why), n in
            sorted(shown.items(), key=lambda x: (-DECISIONS.index(x[0][0]), x[0][2] is False, -x[1], x[0][1]))]


def share(rep):
    """The report's counts alone, for a person to post as a field report (docs/field-reports.md): of the window, its
    length; no source, trust, tenant, run id, identity, time, call or rule description, and no agent name, rule id or
    gap kind but Tracekit's own (AGENTS, share_rules, view.GAP_WORDS)."""
    w, runs, calls, holds = rep["window"], rep["runs"], rep["calls"], rep["holds"]
    ok = sum(x["verdict"] == "verified" for x in runs)
    agents = collections.Counter()
    for name, n in rep["by_agent"].items():
        agents[name if name in AGENTS else "other"] += n
    agents = dict(sorted(agents.items(), key=lambda x: (-x[1], x[0])))
    # the asks that are no hold of their own, as text() says them
    retries = holds["retries"] and f"   ({holds['retries']:,} of the agent's retries of a held call, counted with it)"
    # a total alone reads as calls lost, which most kinds aren't (a late witness): by kind, the signer's own kinds only
    gaps = collections.Counter()
    for kind, n in rep["gaps"]["by_kind"].items():
        gaps[kind if kind in view.GAP_WORDS else "other"] += n
    days = _days(when(w["until"]) - when(w["since"]))
    out = [f"Tracekit {__version__} field report (tracekit report --share): {days}",
           _opening(rep, agents, share_mode=True),
           f"Integrity: the store {rep['store']['verdict']}, {ok} of {len(runs)} runs verify",
           f"Runs that verify, by agent: {_counts(agents) or 'none'}",
           f"Tool calls: {calls['total']:,}   " + _counts({k: calls[k] for k in DECISIONS}),
           f"Holds: {holds['total']:,}   {_counts(holds['outcomes'])}".rstrip() + (retries or ""),
           f"Gaps (signed records that something may be missing): {rep['gaps']['total']:,}"
           + (f"   {_counts(dict(gaps.most_common()))}" if gaps else ""),
           "Denied and flagged calls, by rule (one call can match several rules):"
           + " none" * (not any(g["decision"] != "ask" for g in rep["rules"]))]
    out += share_rules({(g["decision"], g["rule"], g["why"]): g["count"] for g in rep["rules"] if g["decision"] != "ask"})
    # what people did with each rule's holds: one approved nearly every time is a false alarm; a rule that only also
    # matched a held call is not counted
    ours, held = tracekit_rules(), collections.defaultdict(collections.Counter)
    for g in rep["rules"]:
        if g["decision"] == "ask" and g["why"] is not False:
            held[_shared(g["rule"], ours)].update(holds=g["count"], approved=g["approved"],
                                                  rejected=g["rejected_or_expired"])
    out += [HOLDS_BY_RULE + " none" * (not held),
            *(f"  {rid} {c['holds']:,}, {c['approved']:,}, {c['rejected']:,}"
              for rid, c in sorted(held.items(), key=lambda x: (-x[1]["holds"], x[0])))]
    return "\n".join(_escaped(line) for line in out)


def store_config(config, data_dir):
    """The signer config the report reads: --config's file, else --data-dir's directory, else the dev signer's."""
    return load_config(config) if config else {"data_dir": data_dir or dev_data_dir(create=False)}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tracekit report", description="what the agents did in a window, on one page, "
                                 "from the v2 signer's store (read as tracekit view reads it, while the signer runs): "
                                 "runs, tool calls, work done, holds, denies and flags by rule, gaps and whether each "
                                 "run verifies. An operator summary, not evidence. (The compliance report of a bundle is "
                                 "tracekit-report, in contrib/proofpack.)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's store (the default)")
    g.add_argument("--config", help="signer.yaml: report on its store")
    g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey)")
    ap.add_argument("--log-vkey", help="pin this log vkey (`tracekit signer vkey`) instead of the one the store names")
    ap.add_argument("--since", type=when, default="7d", help="7d, 24h, 30m, or an ISO date or time, UTC unless it says "
                                                             "(default: 7d)")
    ap.add_argument("--until", type=when, help="an ISO date or time, not included (default: now)")
    ap.add_argument("--tenant", help="this tenant's runs only (default: every tenant's)")
    ap.add_argument("--content", action="store_true", help="with the dev store or --data-dir: read work-done "
                    "commands, and --data's private path and host names (a signed content.accessed record each)")
    ap.add_argument("--prices", metavar="FILE", help="a JSON price table (as `tracekit cost --prices` takes it): "
                    "Work done then shows cost for the models it names; with none it shows tokens only")
    ap.add_argument("--json", action="store_true", help="print the report as one JSON object")
    ap.add_argument("--merged", metavar="DIR", help="add how many lines the verified runs wrote reached --branch of the "
                    "git repository at DIR in the window, by whether a person reviewed them (reads each run's "
                    "workspace records: a signed content.accessed record each)")
    ap.add_argument("--branch", default="main", help="with --merged: the branch (default: main)")
    ap.add_argument("--forge", choices=("github", "none"), default="github", help="with --merged: where reviews are "
                    "read (github: through `gh api`; none: every line is unknown)")
    o = ap.add_mutually_exclusive_group()
    o.add_argument("--share", action="store_true", help="print its counts alone, to post as a field report: no run id, "
                                                       "path, identity, time or call")
    o.add_argument("--security", action="store_true", help="print a page for a security reviewer: this machine's "
                   "doctor checks (now, not signed), the policy in force, asks and who answered, denies by rule, "
                   "gaps, runs that verify, and what isn't covered")
    o.add_argument("--data", action="store_true", help="print per run the files changed (the hook's report), paths "
                   "and hosts the agent's tools named (asked, not seen; names with --content), and hosts an observer "
                   "saw; never contents or command arguments")
    a = ap.parse_args(argv)
    if a.json and a.share:
        ap.error("argument --share: not allowed with argument --json")
    if a.security and a.content:
        ap.error("--security reads no call content: drop --content")
    if a.content and a.config:
        ap.error("--content is for the dev store or --data-dir")
    if a.merged and (a.share or a.security or a.data):
        ap.error("--merged is a section of the main report: drop --share, --security or --data")
    if a.merged and a.config:
        ap.error("--merged reads workspace records from the vault: use the dev store or --data-dir")
    if (a.branch != "main" or a.forge != "github") and not a.merged:
        ap.error("--branch and --forge go with --merged")
    if a.since >= (time.time() if a.until is None else a.until):
        ap.error("--since must be before --until (default: now)")
    try:
        prices = a.prices and Prices.load(a.prices)
    except (OSError, ValueError) as e:
        print(f"tracekit report: --prices {a.prices}: {e}", file=sys.stderr)
        return 1
    content = None
    try:
        cfg = store_config(a.config, a.data_dir)
        dev, notes = not (a.config or a.data_dir), []
        content, allowed = None, True
        if not (a.share or a.security or a.data and not a.content):
            if dev:
                content = view.dev_content_source("tracekit report", running, notes.append)
            elif a.content or a.merged:
                # lean: --data-dir --content hashes the store twice (here, then in verify_store); reuse the result in
                # verify_store if --content on large stores gets slow
                allowed = view.content_allowed(cfg, "tracekit report", a.log_vkey)
                content = allowed and view.store_content_source(a.data_dir, "tracekit report") or None
        if a.content and a.data and content is None:
            why = "its source could not be opened" if allowed else "the store failed its check"
            notes.append(f"content was requested, but {why}; their arguments could not be read")
        rep = build(cfg, a.since, time.time() if a.until is None else a.until,
                    # --share shows no call, so it reads none: each read is a signed content.accessed record
                    tenant=a.tenant, log_vkey=a.log_vkey, content=content,
                    say=lambda s: print(f"tracekit report: {s}", file=sys.stderr, flush=True), notes=notes,
                    prices=prices, prices_source=a.prices and os.path.basename(a.prices),
                    work_content=a.content and not a.security and not a.data, security=a.security,
                    data=a.data, data_content=a.data and a.content,
                    merged=a.merged and {"cwd": a.merged, "branch": a.branch, "forge": a.forge})
    except (OSError, ValueError, StorageCorrupt, StorageUnavailable) as e:
        print(f"tracekit report: {e}", file=sys.stderr)
        return 1
    finally:
        if hasattr(content, "close"):
            content.close()
    if a.share:
        print(f"tracekit report: {SHARE_NOTE}", file=sys.stderr)
    if a.security:
        rep["security"]["machine"] = machine_security(a.config, a.data_dir)
    print(json.dumps(rep, indent=2) if a.json else share(rep) if a.share else
          security_text(rep, a.config, a.data_dir) if a.security else data_text(rep) if a.data else
          text(rep, a.config, a.data_dir, a.content))
    # as tracekit verify: 1 when the store or a run fails, or a run couldn't be checked
    return int(rep["store"]["verdict"] != "verified" or any(x["verdict"] in ("failed", "error") for x in rep["runs"]))


if __name__ == "__main__":
    sys.exit(main())
