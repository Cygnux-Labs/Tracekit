"""`tracekit proof`: a short Markdown summary of one or more verified v2 runs, for a pull request
(docs/viewer.md#proof-on-a-pull-request).

Verifies each run first (`view.check`, i.e. `verify.v2` against the store's pinned log key or `--log-vkey`) before
reading its records or vault content. A run that fails verification, or has no checkpoint covering it yet, prints only
its verdict and exits 1: unverified records are never summarised. Every count (tool calls, decisions, holds, gaps,
records, workspace changes) comes from the signed records (`view.review()` and `workspace.effect`), matching
`tracekit view` with or without the vault.

Vault content (prompts, commands, tool outputs, workspace paths, model text) is read once per verified run through
`vault_content(..., purpose="tracekit proof")` from a running dev signer (never starting one). Prompts and workspace
paths are shown only when they open their signed commitment (`opened=True`); commands and check results whose arguments
were redacted by the signer (`opened=False`) are classified from the signer's redacted copy and marked redacted. An
item whose vault bytes fail to open its commitment (`EvidenceAlert`) stops the vault read and omits all vault content.
Without retained content, commands and file paths degrade to signed counts and "Said against did" reports that claims
could not be checked rather than saying none was contradicted.

No GitHub client and no network requests: `tracekit proof` prints Markdown starting with `<!-- tracekit-proof -->` so the
author can read it (including the "Asked" prompt) before posting with `gh pr comment`. `--commits` accepts commit SHAs
or a local two-dot git range (`base..HEAD`) with no network.

    tracekit proof [RUN_ID ...] [--run RUN_ID ...] [--commits SPEC ...]
                   [--dev | --config signer.yaml | --data-dir DIR]
                   [--log-vkey VKEY] [--tenant T] [--open] [--out FILE] [--json] [--fail-on LEVEL]

The card grades seven findings (Ask, Scope, Tests, People, Record, Policy, Declaration), each present | partial |
missing | inconclusive with a confidence and the record seqs it rests on. Exit 0: pass; 1: a run did not verify, or a
finding at `--fail-on` or worse has medium confidence or higher or a check's last run failed (default: with `--packet`,
`--note` or `--no-runs` only what the proof says is wrong, `never` for the author's own card); 2: usage or read error.
"""
import argparse
import base64
import bisect
import collections
import functools
import hashlib
import hmac
import html
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
import zlib
from xml.etree import ElementTree

from . import bundle_v2, cli, findings_text, findings_v2, outside_git, privacy, report, taskfit, view
from .core import one_line
from .format import checkpoint
from .policy2 import grammar
from .sdk.client import Incompatible, SignerUnavailable
from .signer.pipeline import SIGNER_RUN
from .signer.rpc_schema import RPCError
from .signer.service import signer_config
from .storage.base import StorageCorrupt, StorageUnavailable
from .verify import summary as verify_summary
from .why.core import ts_seconds
from .why.import_v2 import cite, held_calls
from .why.signed import EvidenceAlert, opens, vault_content

MARKER = "<!-- tracekit-proof -->"
MAX_GROUP_CMDS = 5       # distinct commands shown per shell group; rest collapsed as "+N more"
MAX_FILES = 12           # changed paths listed inline (matches view.py's named[:12])
MAX_FINDINGS = 5         # text-check findings listed inline; rest summarised as "+N more"
MAX_SOURCE = 64         # characters of an observed input's source the card shows
MAX_SEQS = 50           # record seqs a finding keeps per run in its JSON
MAX_SEQS_SHOWN = 6       # record seqs a finding names in the card
MAX_COMMENT_CHARS = 65536  # GitHub pull request comment body limit
MAX_PR_BODY_BYTES = 256 * 1024  # bounded offline PR body file read (GitHub caps PR bodies at 65,536 chars)
MAX_TRAILER_VALUE_CHARS = 512   # skip overly long Co-authored-by / Made-with values before matching
FILE_WRITERS = frozenset(("Edit", "Write", "MultiEdit", "NotebookEdit"))
CONFIDENCE = ("low", "medium", "high")
# --fail-on LEVEL: the statuses that fail the gate (at medium confidence or higher)
FAIL_ON = {"missing": {"missing"}, "partial": {"missing", "partial"},
           "inconclusive": {"missing", "partial", "inconclusive"}, "never": set(), "default": set()}
MAX_SCAN_RUNS = 50       # newest eligible runs scanned when matching --commits
MAX_OVERLAP_HINTS = 3    # recent verified runs suggested on 0-match by workspace.effect overlap
MIN_COMMIT_SHA = 7       # minimum hex prefix length for matching git commits
CMD_WIDTH = report.CALL_WIDTH
# a call one of these rules fired on is never opened in a packet: its arguments hold what the rule is about
SECRET_RULES = taskfit.SHORT_LIST["touching secrets or credentials, or sending them out"] | {"TK-S002", "TK-S003"}
_SALT = re.compile(r"[0-9a-f]{64}")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")   # characters XML 1.0 cannot carry
_HEX_SHA =re.compile(r"^[0-9a-fA-F]{7,40}$")
_GIT_COMMIT_LINE = re.compile(r"^\[(?:detached HEAD|[^\s\[\]]+)(?: \(root-commit\))? ([0-9a-fA-F]{7,40})\](?: |$)")
_COMMIT_NONCREATE_OPTS = frozenset(("--dry-run", "--short", "--long", "--porcelain", "--null", "--help"))
_GIT_INFO_OPTS = frozenset(("-h", "--help", "-v", "--version", "--html-path", "--man-path", "--info-path"))
_MATCH_SOURCE = "named in this run's own `git commit` output; not checked against the repository"

# Display order for shell groups: high-attention groups first, then routine checks and git/shell.
_GROUP_ORDER = (
    ("risky", "Risky"), ("network", "Network / deploy"), ("delete", "Delete"), ("install", "Install"),
    ("test", "Tests"), ("lint", "Lint"), ("build", "Build"), ("git", "Git"), ("shell", "Shell"),
)
_GROUP_RANK = {k: i for i, (k, _) in enumerate(_GROUP_ORDER)}
_FULL_LINE_GROUPS = frozenset(("risky", "network", "delete", "install"))
_RISKY_FAMS = frozenset(("privilege escalation", "database migration or drop", "package publish",
                         "force push", "history rewrite"))
_GIT_FAMS = frozenset(("commit", "push", "merge", "history rewrite"))
_CONTRADICTED_RULES = frozenset(("TK-X205", *findings_text.CLAIMED, *findings_text.DENIED))
_RECORD_REF = re.compile(r"\s*\(record \d+\)")
_HOME_BOUND = r"(?=/|\\(?! )|[\s'\"`()\[\]{}<>,;:|&]|\.(?=\s|\Z)|\Z)"
_TMP_HOMES = frozenset(("/var/tmp", "/private/tmp", "/private/var/tmp"))
_STDOUT_QUOTE_MARKERS = (
    ("failed: its output in the transcript reads “", "failed: its transcript output showed a failure"),
    ("failed: its output reads “", "failed: its output showed a failure"),
)
_KNOWN_HOLD_OUTCOMES = frozenset((view.OPEN, "not answered", "within a grant", "blocked", "flagged",
                                  *view.OUTCOMES.values(), *view.ANSWERS.values()))

# Documented declaration sources (docs/proof.md): structured PR body checkboxes and git commit trailers only.
# Raw PR body text and raw trailer values are never echoed into the card, JSON, or JUnit.
_FENCE_OPEN = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")
_CHECKED_BOX = re.compile(r"^[ ]{0,3}[-*+][ \t]+\[[xX]\][ \t]+(.+)$")
_NEG_PREFIX = re.compile(r"\b(?:no|not|without|never)\s+(?:an?\s+|any\s+|use\s+of\s+)?$")
_PR_NO_AI_PATTERNS = (
    re.compile(r"^no\s+(?:ai|llm|agent|coding[\s-]+agent)(?:\s+(?:assistance|help|tools?|used|was\s+used|involvement))?$"),
    re.compile(r"\bno\s+(?:ai|llm|agent|coding[\s-]+agent)\s+(?:assistance|help|tools?|used|was\s+used|involvement)\b"),
    re.compile(r"\bnot\s+(?:ai|llm|agent|coding[\s-]+agent)[\s-]+(?:assisted|generated|authored|written)\b"),
    re.compile(r"\bdid\s+not\s+use\s+(?:an?\s+)?(?:ai|llm|agent|coding[\s-]+agent)\b"),
    re.compile(r"\b(?:written|authored|created|made|developed|built|coded)\s+without\s+(?:an?\s+)?(?:ai|llm|agent|coding[\s-]+agent)(?:\s+(?:assistance|help|tools?))?\b"),
    re.compile(r"\bwithout\s+(?:ai|llm|agent|coding[\s-]+agent)\s+(?:assistance|help|tools?)\b"),
    re.compile(r"\bhuman[\s-]+only\b"),
)
_PR_AI_PATTERNS = (
    re.compile(r"\b(?:ai|llm|agent|coding[\s-]+agent)[\s-]+(?:assisted|generated|authored|written|aided|co[\s-]?authored)\b"),
    re.compile(r"\b(?:assisted|generated|authored|written|created|developed)\s+(?:by|with)\s+(?:an?\s+)?(?:ai|llm|agent|coding[\s-]+agent|copilot|claude|codex|cursor|gemini|aider|devin|windsurf|cline|opencode|kilo[\s-]+code)\b"),
    re.compile(r"\b(?:used|using)\s+(?:an?\s+)?(?:ai|llm|coding[\s-]+agent|ai[\s-]+(?:assistant|agent|tools?|help|coding))\b"),
    re.compile(r"\bwith\s+(?:ai|llm|agent|coding[\s-]+agent)\s+(?:assistance|help|tools?)\b"),
    re.compile(r"\b(?:ai|llm|coding[\s-]+agent)\s+(?:assistance|help)\b"),
)
_AI_TRAILER_KEYS = {
    "assisted-by": "commit trailer Assisted-by",
    "ai-assisted-by": "commit trailer AI-Assisted-By",
    "generated-by": "commit trailer Generated-by",
}
_AGENT_TRAILER_KEYS = {
    "co-authored-by": "commit trailer Co-authored-by (known agent)",
    "made-with": "commit trailer Made-with (known agent)",
}
_KNOWN_AGENT_EMAILS = frozenset((
    "noreply@anthropic.com",
    "codex@openai.com",
    "copilot@github.com",
    "cursoragent@cursor.com",
    "gemini@google.com",
    "gemini-code-assist@google.com",
    "aider@aider.chat",
    "devin@cognition.ai",
    "windsurf@codeium.com",
    "noreply@opencode.ai",
    "kilocode@kilocode.ai",
    "noreply@kilocode.ai",
    "cline@cline.bot",
    "roo@roocode.com",
    "q@amazon.com",
))
_KNOWN_GITHUB_BOT_LOGINS = frozenset((
    "copilot",
    "copilot-swe-agent[bot]",
    "github-copilot[bot]",
    "devin-ai-integration[bot]",
    "gemini-code-assist[bot]",
    "claude[bot]",
    "codex[bot]",
    "cursor[bot]",
    "aider[bot]",
    "cline[bot]",
    "opencode[bot]",
    "kilo-code[bot]",
    "amazon-q-developer[bot]",
))
_KNOWN_MADE_WITH_AGENTS = frozenset((
    "claude",
    "claude code",
    "codex",
    "openai codex",
    "copilot",
    "github copilot",
    "cursor",
    "gemini",
    "gemini cli",
    "aider",
    "devin",
    "windsurf",
    "cline",
    "roo code",
    "opencode",
    "kilo code",
    "amazon q",
))


@functools.lru_cache(maxsize=16)
def _home_regexes(path):
    """Compiled patterns matching a qualifying home dir (>= 2 parts, non-temp) and alternate spellings of it."""
    p = path.replace("\\", "/").rstrip("/")
    is_drive = len(p) >= 3 and p[0].isalpha() and p[1] == ":" and p[2] == "/"
    body = p[2:] if is_drive else p
    parts = [part for part in body.split("/") if part]
    if len(parts) < 2 or p in _TMP_HOMES:
        return ()
    segs = [re.escape(part).replace(r"\ ", r"\\? ") for part in parts]
    if is_drive:
        d, sep = re.escape(p[0]), r"(?:/|\\{1,2})"
        return (
            re.compile(rf"(?:(?<=file:///)|(?<=file://)|(?<![A-Za-z0-9_./\\-])){d}:{sep}"
                       + sep.join(segs) + _HOME_BOUND, re.I),
            re.compile(rf"(?:(?<=file://)|(?<![A-Za-z0-9_./\\-]))/(?:mnt/)?{d}/"
                       + "/".join(segs) + _HOME_BOUND, re.I),
        )
    if not p.startswith("/"):
        return ()
    return (re.compile(r"(?:(?<=file://)|(?<![A-Za-z0-9_./\\-]))/" + "/".join(segs) + _HOME_BOUND),)


_ANY_HOME = re.compile(r"(?<![\w./\\:-])/(?:Users|home)/(?!Shared(?=/))[^/\s'\"`]+(?=/)")   # /Users/Shared is no one's


def _strip_home(text):
    """Replace a home prefix with `~`: your own (including alternate spellings of it) and any `/Users/<name>` or
    `/home/<name>` (the author's, on a card CI recomputes). The content stays as signed in openings.json."""
    raw = os.path.expanduser("~")
    paths = (raw, os.path.realpath(raw)) if os.path.isabs(raw) else (raw,)
    s = _ANY_HOME.sub("~", text)
    s = s
    for h in sorted({os.path.normpath(p).rstrip("/\\") for p in paths}, key=len, reverse=True):
        for pat in _home_regexes(h):
            s = pat.sub("~", s)
    return s


def _clean(text):
    """Strip terminal/control/bidi characters, collapse to one line, and shorten your own home prefix."""
    return _strip_home(one_line(text))


def _clean_cmd(cmd):
    """Normalize a shell command to one display line, joining non-empty lines with `; `."""
    return "; ".join(p for p in (_clean(ln) for ln in str(cmd).splitlines()) if p)


def _code(text):
    """Wrap sanitized text in a CommonMark inline code span that cannot be broken by embedded backticks."""
    s = _clean(text)
    if not s:
        return "``"
    fence = "`" * (max((len(m.group(0)) for m in re.finditer(r"`+", s)), default=0) + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def _code_block(code_lines, lang="bash"):
    """Wrap command lines in a CommonMark fenced code block that embedded backticks cannot close."""
    cleaned = [_clean(line) for line in code_lines]
    fence = "`" * max(max((len(m.group(0)) for line in cleaned for m in re.finditer(r"`+", line)), default=2) + 1, 3)
    return [f"{fence}{lang}", *cleaned, fence]


def _short_cmd(cmd):
    """Normalize a shell command to one line and cut from the end at `CMD_WIDTH`."""
    full = _clean_cmd(cmd)
    return full if len(full) <= CMD_WIDTH else full[:CMD_WIDTH - 1].rstrip() + "…"


def _tool_counts(counts):
    return ", ".join(f"{_code(t)} ({n})" for t, n in counts.items())


def _no_content_why(vault_status):
    return {"alert": "vault content did not open its signed commitment", "refused": "vault read refused",
            "packet": "not opened in the packet"}.get(vault_status, "no retained content")


def _shell_group(cmd, fams):
    """Place one shell command into a single display group, preferring its riskiest family."""
    if fams & _RISKY_FAMS:
        return "risky"
    if fams & {"recursive delete", "delete"}:
        return "delete"
    if fams & {"deploy", "network"}:
        return "network"
    if "install" in fams:
        return "install"
    if fams & _GIT_FAMS or any(findings_text.command_argv(w)[0] == "git" for w in findings_text.simple_commands(cmd)):
        return "git"
    return next((k for k in ("build", "lint", "test") if k in fams), "shell")


def _select_runs(cfg, run_ids, tenant=None, include_open=False, wait_s=None, say=None):
    """Resolve explicit `--run` / positional ids (preserving order) or the store's latest finished run (default).

    Returns a list of `(tenant, run_id)` keys. Raises ValueError on missing or ambiguous run ids.
    """
    if run_ids:
        r = view.reader(cfg)
        try:
            keys = []
            for rid in dict.fromkeys(run_ids):
                if tenant is not None:
                    if (tenant, rid) not in r.runs:
                        raise ValueError(f"run {rid!r} not found in tenant {tenant!r}")
                    keys.append((tenant, rid))
                    continue
                matches = sorted(k for k in r.runs if k[1] == rid and k[1] != SIGNER_RUN[1])
                if not matches:
                    raise ValueError(f"run {rid!r} not found in store")
                if len(matches) > 1:
                    raise ValueError(f"run {rid!r} exists in multiple tenants ({', '.join(k[0] for k in matches)}); pass --tenant")
                keys.append(matches[0])
            return keys
        finally:
            r.close()

    runs, _, _ = cli.recent_runs(cfg, tenant=tenant, wait_s=wait_s, say=say)
    final = [x for x in runs if x[1] == "run.final"]
    if not include_open and say:
        for (_, rid), state, agent in runs[:len(runs) - len(final)]:
            why = "still closing" if state == "run.closing" else "still open (pass --open to inspect it)"
            say(f"the newer run {rid} ({agent}) is {why}" + ("; using the last finished run before it" if final else ""))
    pick = runs if include_open else final
    if not pick:
        raise ValueError("no runs in store yet" if not runs else
                         "no finished run in store yet (pass --open to inspect the newest open run, or --run ID)")
    return [pick[0][0]]


def _read_vault(records, connect, salts=None, purpose="tracekit proof"):
    """Read vaulted content once for verified `records`: (opened_map, all_items, vault_status, detail). `salts`: a dict
    that gets each opened item's salt by run_seq; `purpose`: what each signed content.accessed says the read was for."""
    if connect is None:
        return {}, {}, "unavailable", None
    client = None
    try:
        client = connect()
        opened_map, all_items = {}, {}
        for seq, body, opened in vault_content(client, records, purpose, salts=salts):
            all_items[seq] = (body, opened)
            if opened:
                opened_map[seq] = body
        return opened_map, all_items, "ok", None
    except EvidenceAlert as e:
        return {}, {}, "alert", _clean(str(e))
    except RPCError as e:
        return {}, {}, "refused", _clean(f"{e.code}: {e}")
    except (SignerUnavailable, Incompatible, OSError) as e:
        return {}, {}, "unavailable", _clean(str(e))
    finally:
        if client is not None:
            try:
                client.close()
            except OSError:
                pass


def _extract_prompt(records, opened_vault, all_vault=None):
    """(prompt_text_or_None, prompt_state) using `view.first_prompt` (`shown` | `redacted` | `unavailable` | `none`)."""
    obs = [r["event"] for r in records if r["event"]["type"] == "input.observed"]
    clean_ml = lambda v: "\n".join(_clean(ln) for ln in v.splitlines()) if isinstance(v, str) else v   # noqa: E731
    prompt = view.first_prompt(
        {"tape": "INPUT", "v2": {**(e.get("data") or {}), "value": clean_ml(opened_vault.get(e["run_seq"]))}}
        for e in obs)
    if prompt is not None:
        return prompt, "shown"
    trusted = [e for e in obs if view.is_person_prompt(e.get("data"))]
    if not trusted:
        return None, "none"
    return None, "redacted" if all_vault and any(e["run_seq"] in all_vault for e in trusted) else "unavailable"


def _extract_workspace(records, opened_vault):
    """Summarize hook-reported `ext.workspace.effect` records (counts match `tracekit view` with or without vault)."""
    ws_records, truncated, extra_more, unnamed = 0, False, 0, 0
    counts, by_path = collections.Counter(), collections.OrderedDict()
    for rec in records:
        e, d = rec["event"], rec["event"].get("data") or {}
        if not (e["type"] == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list)):
            continue
        ws_records += 1
        truncated = truncated or (d.get("truncated") is True)
        extra_more += d["more"] if type(d.get("more")) is int and d["more"] > 0 else 0
        changes = [c for c in d["changes"] if isinstance(c, dict)]
        for c in changes:
            if c.get("op") in ("created", "modified", "deleted"):
                counts[c["op"]] += 1
        kept = opened_vault.get(e["run_seq"])
        paths = kept.get("paths") if isinstance(kept, dict) else None
        if isinstance(paths, list) and len(paths) == len(changes):
            for c, p in zip(changes, paths):
                if isinstance(p, str) and c.get("op") in ("created", "modified", "deleted"):
                    by_path[p] = (c["op"], _clean(privacy.redact_text(p)[0]))
        elif changes:
            unnamed += 1
    files = [{"path": shown_p, "op": op} for op, shown_p in by_path.values()]
    return {
        "source": "hook", "records": ws_records, "created": counts["created"], "modified": counts["modified"],
        "deleted": counts["deleted"], "total": sum(counts.values()) + extra_more, "more": extra_more,
        "truncated": truncated, "paths_available": bool(by_path and unnamed == 0), "unnamed": unnamed,
        "files": files[:MAX_FILES], "files_omitted": max(len(files) - MAX_FILES, 0),
    }


_SEPARATORS = frozenset(("|", "||", "|&", ";", ";;", "&"))


_SHELLS = frozenset(("sh", "bash", "zsh", "dash"))


def _peeled(cmd):
    """`(command, negated)`: `cmd` less a leading `!` (negated: its exit status is the opposite of the check's) and a
    `sh -c '<command>'` wrapper, so the check inside is seen as one."""
    try:
        words = shlex.split(cmd)
    except ValueError:
        return cmd, False
    negated = bool(words) and words[0] == "!"
    words = words[negated:]
    if len(words) == 3 and words[0] in _SHELLS and words[1] in ("-c", "-lc", "-ec"):
        return _peeled(words[2])[0], negated
    return (shlex.join(words) if negated else cmd), negated


_RUNS_NOTHING = frozenset(("--collect-only", "--co", "--no-run", "--version", "--help", "-h", "--setup-plan",
                           "--setup-only", "--markers", "--fixtures", "--fixtures-per-test", "--listTests",
                           "--list-tests", "--dry-run", "--just-print", "--list", "-list", "--notest"))
_HIDES_STATUS = frozenset(("--exit-zero", "--passWithNoTests", "--pass-with-no-tests", "--ignore-errors"))
# an abbreviation argparse accepts of --collect-only, `go test -list=RE`, `--ignore=ALL` (ruff), pytest's options in the env
_RUNS_NOTHING_RE = re.compile(r"^(?:--collect-o(?:n(?:l(?:y)?)?)?|-list=.*|--ignore=(?:.*,)?ALL(?:,.*)?"
                              r"|PYTEST_ADDOPTS=.*(?:--collect-only|--co\b).*)$")
_MAKE_I = re.compile(r"^-[A-Za-z]*i[A-Za-z]*$")
_MAKE_N = re.compile(r"^-[A-Za-z]*n[A-Za-z]*$")
_STATUS_ELSEWHERE = ("the command was piped on, followed by `||` or `;`, or run in the background, so its exit status "
                     "is not the check's")


def _status_hidden(cmd, args):
    """Why the exit status a check's signed result carries is not the check's, or `""`: the command is piped on,
    followed by `||` or `;` or `&`, spans several lines, runs in the background (its result comes at once), or is told
    to run no test or to ignore failures (the listed flags: `pytest --collect-only`, `--version`, `make -n`, `make -i`,
    `ruff check --exit-zero`, `cargo test --no-run`, `jest --passWithNoTests`, ...). A test selection that matches
    nothing (`go test -run NoSuch`) is out of reach."""
    if isinstance(args, dict) and args.get("run_in_background") or "\n" in cmd.strip():
        return _STATUS_ELSEWHERE
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        words = list(lex)
    except ValueError:   # a quote that never closes: nobody can say where the check ends
        return _STATUS_ELSEWHERE
    if any(t in _SEPARATORS for t in words):
        return _STATUS_ELSEWHERE
    segments, cur = [], []
    for t in words:   # `a && b`: each command's own words, so a flag of one is not another's
        if t == "&&":
            segments.append(cur)
            cur = []
        else:
            cur.append(t)
    for seg in [*segments, cur]:
        line = _peeled(shlex.join(seg))[0]
        if not {"test", "lint", "build"} & findings_text.command_facts(line)[0]:
            continue   # `python --version && pytest`: the version call is no check
        prog = next((w for w in seg if "=" not in w), "")
        toks = list(seg)
        if prog in _SHELLS and "-c" in seg[1:]:   # `sh -c 'pytest --co'`: the quoted command's words too
            try:
                toks += shlex.split(seg[seg.index("-c") + 1])
            except (ValueError, IndexError):
                return _STATUS_ELSEWHERE
        make = os.path.basename(prog) == "make"
        for i, t in enumerate(toks):
            if (t in _RUNS_NOTHING or _RUNS_NOTHING_RE.match(t) or make and _MAKE_N.match(t)
                    or t == "--ignore" and toks[i + 1:i + 2] == ["ALL"]):
                return f"ran with {_code(t)}: runs no test"
            if t in _HIDES_STATUS or make and _MAKE_I.match(t):
                return f"ran with {_code(t)}: its exit status is not the check's"
    return ""


def _check_outcome(decision, result_rec, res_body, transcript_fail):
    if result_rec is None:
        return "blocked" if decision == "deny" else "not run" if decision == "ask" else "no recorded result"
    if (result_rec["event"]["data"].get("ok") is False
            or isinstance(res_body, dict) and findings_text.result_failure(res_body) or transcript_fail):
        return "failed"
    return "passed"


def _extract_commands_and_checks(records, all_vault, packet=False):
    """Group shell commands, count non-shell tools, and record test/lint/build outcomes (including redacted calls).
    `packet`: a reviewer's packet opens shell calls and file writes only, so a call it did not open of a tool that is no
    shell is an other tool, not an unread one."""
    folds, _ = held_calls(records)
    results_by_did = {r["event"]["data"]["decision_id"]: r for r in records
                      if r["event"]["type"] == "tool.result" and r["event"]["data"].get("decision_id")}
    transcript_fails = {}
    for r in records:
        if r["event"]["type"] == "model.exchange" and r["event"]["run_seq"] in all_vault:
            for tcid, why in findings_text.transcript_results(all_vault[r["event"]["run_seq"]][0]).items():
                if why:
                    transcript_fails.setdefault(tcid, why)

    groups = {k: collections.Counter() for k, _ in _GROUP_ORDER}
    shown = {k: {} for k, _ in _GROUP_ORDER}
    group_totals, other_tools, unreadable_tools, redacted_tools = (collections.Counter() for _ in range(4))
    shell_total = total_calls = redacted_calls = 0
    checks = {k: {"count": 0, "redacted": 0, "last": None} for k in ("test", "lint", "build")}
    check_runs = []   # every check run in record order: its decision's run_seq, family and outcome

    for rec in records:
        e = rec["event"]
        if e["type"] != "policy.decision" or e.get("run_seq") in folds:
            continue
        total_calls += 1
        d, seq = e.get("data") or {}, e["run_seq"]
        tool, decision = _clean(d.get("tool") or "unknown"), d.get("decision")
        item = all_vault.get(seq)
        if item is None:
            (unreadable_tools if d.get("args_commitment") and not (packet and d.get("tool") not in report.SHELL_TOOLS)
             else other_tools)[tool] += 1
            continue
        body, opened = item
        is_redacted = not opened
        redacted_calls += int(is_redacted)
        # only a shell tool's command is a command: an MCP tool's `command` argument is not a test run
        cmd = findings_text.shell_command(body) if d.get("tool") in report.SHELL_TOOLS else None
        if cmd is None:
            (redacted_tools if is_redacted else other_tools)[tool] += 1
            continue

        shell_total += 1
        inner, negated = _peeled(cmd)
        fams = findings_text.command_facts(inner)[0]
        grp = _shell_group(cmd, fams)
        key = (cmd, is_redacted)
        groups[grp][key] += 1
        if key not in shown[grp]:
            shown[grp][key] = _clean_cmd(cmd) if grp in _FULL_LINE_GROUPS else _short_cmd(cmd)
        group_totals[grp] += 1

        rrec = results_by_did.get(d.get("decision_id"))
        res_item = all_vault.get(rrec["event"]["run_seq"]) if rrec else None
        res_body = res_item[0] if res_item is not None else None
        call_redacted = is_redacted or bool(res_item is not None and not res_item[1])
        outcome = _check_outcome(decision, rrec, res_body, transcript_fails.get(d.get("tool_use_id")))
        why = (negated and "negated with `!`, so its exit status is the opposite of the check's"
               or _status_hidden(cmd, body)) if outcome == "passed" else ""
        if why:
            outcome = "unknown"   # a pipe, `||`, `;`, `!`, a background run or a flag: the exit status isn't the check's
        for fam in ("test", "lint", "build"):
            if fam in fams:
                checks[fam]["count"] += 1
                checks[fam]["redacted"] += int(call_redacted)
                checks[fam]["last"] = {"command": _short_cmd(cmd), "status": outcome, "redacted": call_redacted}
                check_runs.append({"seq": seq, "fam": fam, "status": outcome, "why": why})

    grouped_list = [
        {"key": k, "label": label, "count": group_totals[k],
         "commands": [{"command": shown[k][(c, r)], "count": n, "redacted": r}
                      for (c, r), n in groups[k].most_common(MAX_GROUP_CMDS)],
         "omitted": max(len(groups[k]) - MAX_GROUP_CMDS, 0)}
        for k, label in _GROUP_ORDER if group_totals[k]
    ]
    return {
        "total_calls": total_calls, "shell_total": shell_total, "redacted_calls": redacted_calls,
        "groups": grouped_list, "other_tools": dict(other_tools.most_common()),
        "unreadable_tools": dict(unreadable_tools.most_common()),
        "redacted_tools": dict(redacted_tools.most_common()), "checks": checks, "check_runs": check_runs,
    }


def _drop_stdout_quote(text):
    """Drop TK-X205's trailing stdout quote at the last match of either spelling."""
    if not text.endswith("”"):
        return text
    idx, repl = max(((text.rfind(m), r) for m, r in _STDOUT_QUOTE_MARKERS), key=lambda pair: pair[0])
    return text[:idx] + repl if idx >= 0 else text


def _plain_detail(what):
    """Sanitize a `findings_text` detail string: drop record refs and TK-X205 stdout quotes, redact, strip home."""
    text = _drop_stdout_quote(_RECORD_REF.sub("", str(what or "")).strip().rstrip("."))
    return _clean(privacy.redact_text(text)[0])


def _said_result(status, reason=None, findings=()):
    items = list(findings)
    return {"status": status, "reason": reason, "findings": items,
            "contradicted": sum(1 for x in items if x["kind"] == "contradicted"),
            "unmentioned": sum(1 for x in items if x["kind"] == "unmentioned")}


def _extract_said_vs_did(records, all_vault, vault_status):
    """Run `findings_v2.analyze` over already-read vault content and distill `findings_text` results."""
    if vault_status == "alert":
        return _said_result("uncheckable", _no_content_why("alert"))

    def content_iter(wanted):
        for rec in wanted:
            seq = rec["event"]["run_seq"]
            if seq in all_vault:
                yield seq, *all_vault[seq]

    analysis = findings_v2.analyze(records, content_iter if all_vault else None)
    items = [
        {"rule": v["rule"], "title": findings_text.TITLES.get(v["rule"], v["rule"]), "severity": v["severity"],
         "kind": "contradicted" if v["rule"] in _CONTRADICTED_RULES else "unmentioned",
         "redacted": bool(v.get("redacted")), "detail": _plain_detail(detail.get("what"))}
        for finding, detail in zip(analysis["findings"], analysis["shown"]["details"])
        for v in (finding["verdict"],) if v["rule"] in findings_text.CHECKS
    ]
    items.sort(key=lambda x: (0 if x["kind"] == "contradicted" else 1))
    if items:
        return _said_result("findings", findings=items)

    checks = (analysis.get("coverage") or {}).get("verdict", {}).get("checks") or {}
    not_checkable, msg_checked = collections.Counter(), 0
    for rule in findings_text.MESSAGE_CHECKS:
        c = checks.get(rule) or {}
        msg_checked += c.get("checked", 0)
        for entry in c.get("not_checkable") or ():
            not_checkable[entry["reason"]] += entry.get("n", 0)

    if not_checkable or (vault_status != "ok" and any(
            r["event"]["type"] == "model.exchange" and r["event"]["data"].get("phase") == "response" for r in records)):
        reason = (_no_content_why(vault_status) if not_checkable.get("no_content") or vault_status != "ok" else
                  "a call a claim rests on has no recorded result" if not_checkable.get("no_result") else
                  "analysis time budget reached" if not_checkable.get("budget") else
                  ", ".join(sorted(not_checkable)))
        return _said_result("uncheckable", reason)
    return _said_result("no_messages", "no model messages recorded") if msg_checked == 0 else _said_result("clean")


def _failure_summary(rep, code):
    buf = io.StringIO()
    verify_summary(rep, code, rep.integrity, rep.assurance, stream=buf)
    lines = [_clean(ln) for ln in buf.getvalue().splitlines() if ln.strip() and ln.strip() != "Add --detail to see each check."]
    return " ".join(lines) or f"{rep.integrity}: verification failed"


def _assurance_label(rv):
    bits = [rv["assurance"]]
    if rv["same_user"]:
        bits.append("same-user signer")
    if str(rv.get("anchoring") or "").startswith("NOT ANCHORED"):
        bits.append("no witness")
    return ", ".join(bits)


def _source_label(cfg, config, data_dir):
    return ("the Postgres store" if cfg.get("storage") else os.path.basename(config) if config else
            "data-dir" if data_dir else "dev store")


def _run_cmd(argv, cwd=None, timeout=30):
    return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False, timeout=timeout)


def _git_bytes(args, cwd=None, stdin=None, timeout=30):
    return subprocess.run(
        ["git", "-c", "safe.bareRepository=explicit", *args],
        cwd=cwd, input=stdin, capture_output=True, check=False, timeout=timeout,
    )


def _git_says(args, cwd):
    """The one-line answer of `git <args>` in `cwd`, or "" when git can't say (an older git, no repository, no git)."""
    try:
        proc = _run_cmd(["git", *args], cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def _validate_range(spec):
    """Validate a two-dot git revision range like `base..HEAD` -> `(spec, merge_base_diff_spec)`.

    Rejects `...` (symmetric difference includes base-branch commits) and guards against option injection.
    """
    if not spec or spec.startswith("-") or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in spec):
        raise ValueError(f"invalid commit range {spec!r}")
    if "..." in spec:
        raise ValueError(f"invalid commit range {spec!r}: use two-dot range base..HEAD "
                         "(three-dot '...' includes base-branch commits)")
    left, right = spec.split("..", 1)
    if not left or not right or ".." in right or left.startswith("-") or right.startswith("-"):
        raise ValueError(f"invalid commit range {spec!r}: expected two-dot range like base..HEAD")
    return spec, f"{left}...{right}"


def _parse_commit_tokens(commits):
    """Split and syntax-validate `--commits` specs before running any subprocess."""
    tokens = []
    for raw in commits:
        text = str(raw)
        if any(ord(c) < 32 or ord(c) == 127 for c in text):
            raise ValueError(f"invalid commit {raw!r}: expected {MIN_COMMIT_SHA}-40 hex characters or a git range like base..HEAD")
        for part in text.split(","):
            tok = part.strip(" ")
            if not tok:
                continue
            if ".." in tok:
                rev_spec, diff_spec = _validate_range(tok)
                tokens.append(("range", rev_spec, diff_spec))
            elif _HEX_SHA.fullmatch(tok):
                tokens.append(("sha", tok.lower(), None))
            else:
                raise ValueError(f"invalid commit {tok!r}: expected {MIN_COMMIT_SHA}-40 hex characters or a git range like base..HEAD")
    if not tokens:
        raise ValueError("--commits requires at least one commit SHA (7-40 hex chars) or git range (e.g. base..HEAD)")
    return tokens


def _resolve_commits(commits=(), cwd=None):
    """Resolve `--commits` (explicit SHAs or local `git rev-list` two-dot ranges) to
    `(commit_shas, changed_files, label, pr)` (`pr`: `_pr_info`). Never makes network requests or writes to git."""
    tokens = _parse_commit_tokens(commits)
    if _git_says(["rev-parse", "--show-object-format"], cwd) == "sha256":
        raise ValueError("this repository uses SHA-256 object ids, which tracekit proof does not support yet "
                         "(commit ids are read as 7-40 hex digits)")
    shas, files, parents_of = [], [], {}   # `parents_of`: each commit in full -> its parents
    for kind, tok, diff_spec in tokens:
        if kind == "range":
            try:
                proc = _run_cmd(["git", "rev-list", "--reverse", "--parents", tok, "--"], cwd=cwd)
            except FileNotFoundError:
                raise ValueError("git not found; pass explicit commit SHAs with --commits <sha>[,...]") from None
            except subprocess.TimeoutExpired:
                raise ValueError(f"git rev-list {tok} timed out") from None
            if proc.returncode != 0:
                err = one_line(proc.stderr or proc.stdout or f"exit {proc.returncode}")
                if _git_says(["rev-parse", "--is-shallow-repository"], cwd) == "true":
                    raise ValueError(f"commit range {tok!r}: the base isn't in this clone's history; fetch it "
                                     f"(Actions: `fetch-depth: 0`) ({err})")
                raise ValueError(f"git rev-list {tok!r} failed ({err})")
            lines = [ln.lower().split() for ln in proc.stdout.split("\n") if ln.strip()]
            found = [ln[0] for ln in lines if _HEX_SHA.fullmatch(ln[0])]
            if not found:
                raise ValueError(f"commit range {tok!r} matched no commits")
            shas.extend(found)
            parents_of.update({ln[0]: ln[1:] for ln in lines if _HEX_SHA.fullmatch(ln[0])})
            try:
                diff = _run_cmd(["git", "-c", "core.quotepath=false", "diff", "--name-only", "--no-renames",
                                 diff_spec, "--"], cwd=cwd)   # a rename is its old path deleted and its new one added
                if diff.returncode == 0:
                    files.extend(ln.strip() for ln in diff.stdout.split("\n") if ln.strip())
            except (OSError, subprocess.TimeoutExpired):
                pass
        else:
            shas.append(tok)
            try:   # the commit in full, with its parents
                one = _run_cmd(["git", "rev-list", "--parents", "-n", "1", tok, "--"], cwd=cwd).stdout.lower().split()
                if one and _HEX_SHA.fullmatch(one[0]):
                    parents_of[one[0]] = one[1:]
                    shas[-1] = one[0]
            except (OSError, subprocess.TimeoutExpired):
                pass
            try:
                diff = _run_cmd(["git", "-c", "core.quotepath=false", "diff-tree", "--no-commit-id",
                                 "--name-only", "--no-renames", "-r", "--root", tok, "--"], cwd=cwd)
                if diff.returncode == 0:
                    files.extend(ln.strip() for ln in diff.stdout.split("\n") if ln.strip())
            except (OSError, subprocess.TimeoutExpired):
                pass
    shas = list(dict.fromkeys(shas))
    files = list(dict.fromkeys(files))
    short = ", ".join(s[:7] for s in shas[:3]) + ("…" if len(shas) > 3 else "")
    label = f"commit {shas[0][:7]}" if len(shas) == 1 else f"{len(shas)} commits ({short})"
    return shas, files, label, _pr_info(files, _commit_times(shas, cwd), shas, cwd, parents_of)


def _without_packet(pr, packet_dir):
    """`pr` less the packet's own directory: the files the packet is committed as are not the agent's work."""
    rel = _rel(os.path.abspath(packet_dir), pr["top"]) if pr else None
    if rel:
        pr["files"] = [f for f in pr["files"] if not (_norm_rel(f) == rel or _norm_rel(f).startswith(rel + "/"))]
        pr["packet"] = rel
    return pr


def _ignored(pr, paths):
    """The `paths` (repository-relative) git ignores or that lie in the packet's directory: what a run writes beside the
    work (a cache, a build directory), never the PR's."""
    paths = [p for p in paths if p]
    skip = {p for p in paths if pr.get("packet") and (p == pr["packet"] or p.startswith(pr["packet"] + "/"))}
    rest = [p for p in paths if p not in skip]
    if rest:
        try:
            out = subprocess.run(["git", "check-ignore", "-z", "--stdin"], cwd=pr["cwd"], input="\0".join(rest) + "\0",
                                 capture_output=True, text=True, check=False, timeout=30).stdout
            skip |= {p for p in out.split("\0") if p}
        except (OSError, subprocess.TimeoutExpired):
            pass
    return skip


def _pr_info(files, times, shas, cwd, parents_of=None):
    """What the card compares runs with: the PR's changed `files`, the commits' `times`, its commits `shas` (the last is
    the head), the repository's top directory (where relative paths start) and `places`: the commits where a run's work
    on this PR happened, the base (a parent of the range's first commit, outside the range) and each commit of the range;
    `root`: the range holds a first commit, so a look before any commit (`(initial)`) saw it."""
    parents_of = parents_of or {}
    places = {*shas, *(p for ps in parents_of.values() for p in ps if p not in parents_of)}
    try:
        top = _run_cmd(["git", "rev-parse", "--show-toplevel"], cwd=cwd).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        top = ""
    return {"files": files, "times": times, "shas": shas, "head": shas[-1], "cwd": cwd, "places": places,
            "bases": sorted(places - set(shas)),
            "root": any(not ps for ps in parents_of.values()), "top": os.path.realpath(top) if top else None}


def _commit_times(shas, cwd):
    """The commit times (seconds since the epoch) of `shas`, or [] when git can't say."""
    try:
        proc = _run_cmd(["git", "show", "-s", "--format=%ct", *shas, "--"], cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [int(ln) for ln in proc.stdout.split() if ln.isdigit()] if proc.returncode == 0 else []


def _read_pr_body_file(path):
    """Read an offline pull request body file under `MAX_PR_BODY_BYTES`. Raises ValueError on missing/dir/oversized."""
    if not path or not os.path.isfile(path):
        raise ValueError(f"PR body file {path!r} does not exist or is not a regular file")
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_PR_BODY_BYTES + 1)
    except OSError as e:
        raise ValueError(f"cannot read PR body file {path!r}: {_clean(e.strerror or type(e).__name__)}") from None
    if len(raw) > MAX_PR_BODY_BYTES:
        raise ValueError(f"PR body file {path!r} exceeds the {MAX_PR_BODY_BYTES // 1024} KiB limit")
    return raw.decode("utf-8", "replace")


def _strip_md_non_body(text):
    """Yield lines of Markdown `text` outside fenced code blocks (backticks/tildes) and HTML `<!-- ... -->` comments."""
    in_fence = None
    in_comment = False
    for raw_line in text.splitlines():
        if in_fence is not None:
            ch, n = in_fence
            stripped = raw_line.lstrip(" ")
            if len(raw_line) - len(stripped) <= 3:
                rest = stripped.rstrip(" \t")
                if len(rest) >= n and set(rest) == {ch}:
                    in_fence = None
            continue
        line = raw_line
        out = []
        while line:
            if in_comment:
                end = line.find("-->")
                if end == -1:
                    line = ""
                else:
                    line = line[end + 3:]
                    in_comment = False
            else:
                start = line.find("<!--")
                if start == -1:
                    out.append(line)
                    line = ""
                else:
                    out.append(line[:start])
                    line = line[start + 4:]
                    in_comment = True
        cleaned = "".join(out)
        m = _FENCE_OPEN.match(cleaned)
        if m:
            tok = m.group(1)
            if tok[0] == "~" or "`" not in cleaned[m.end():]:
                in_fence = (tok[0], len(tok))
                continue
        if cleaned:
            yield cleaned


def _parse_pr_body_declarations(text):
    """Parse documented checked task-list boxes from PR body `text`. Returns `{"ai": bool, "no_ai": bool}` only."""
    ai, no_ai = False, False
    for line in _strip_md_non_body(text):
        m = _CHECKED_BOX.match(line)
        if not m:
            continue
        label = re.sub(r"[*_`]+", "", m.group(1).strip())
        label = re.sub(r"\s+", " ", label).strip().lower()
        if not label:
            continue
        if any(pat.search(label) for pat in _PR_NO_AI_PATTERNS):
            no_ai = True
            continue
        for pat in _PR_AI_PATTERNS:
            hit = pat.search(label)
            if hit and not _NEG_PREFIX.search(label[max(0, hit.start() - 32):hit.start()]):
                ai = True
                break
    return {"ai": ai, "no_ai": no_ai}


def _extract_trailer_email(val):
    """Extract the exact lowercased mailbox from a trailing `<addr>` in `val`, or None."""
    v = val.strip()
    if not v.endswith(">"):
        return None
    lt = v.rfind("<")
    if lt == -1:
        return None
    addr = v[lt + 1:-1]
    if not addr or "@" not in addr or any(c.isspace() or c in "<>" for c in addr):
        return None
    return addr.lower()


def _is_known_agent_email(addr):
    """Whether exact lowercased mailbox `addr` is one of the documented coding-agent addresses."""
    if not addr:
        return False
    if addr in _KNOWN_AGENT_EMAILS:
        return True
    local, _, host = addr.partition("@")
    if host != "users.noreply.github.com":
        return False
    if local in _KNOWN_GITHUB_BOT_LOGINS:
        return True
    prefix, plus, slug = local.partition("+")
    return bool(plus and prefix.isdigit() and slug in _KNOWN_GITHUB_BOT_LOGINS)


def _is_known_trailer_agent(key, val):
    """Whether a `Co-authored-by:` or `Made-with:` trailer value matches the documented coding-agent allowlist."""
    if len(val) > MAX_TRAILER_VALUE_CHARS:
        return False
    if key == "co-authored-by":
        return _is_known_agent_email(_extract_trailer_email(val))
    if key == "made-with":
        norm = re.sub(r"\s+", " ", val).strip().lower()
        return norm in _KNOWN_MADE_WITH_AGENTS or _is_known_agent_email(_extract_trailer_email(val))
    return False


def _commit_trailer_declarations(pr):
    """Read documented AI-assistance git trailers from `pr["shas"]` locally. Returns `(fixed_labels, checked_ok)`."""
    shas = (pr or {}).get("shas") or ()
    if not shas:
        return [], False
    try:
        proc = _run_cmd(["git", "show", "-s", "--format=%(trailers:unfold,only)%n", *shas, "--"], cwd=pr["cwd"])
    except (OSError, subprocess.TimeoutExpired):
        return [], False
    if proc.returncode != 0:
        return [], False
    found = []
    for raw in proc.stdout.splitlines():
        key, sep, val = raw.partition(":")
        if not sep:
            continue
        k = key.strip().lower()
        v = val.strip()
        if not v:
            continue
        if k in _AI_TRAILER_KEYS:
            found.append(_AI_TRAILER_KEYS[k])
        elif k in _AGENT_TRAILER_KEYS and _is_known_trailer_agent(k, v):
            found.append(_AGENT_TRAILER_KEYS[k])
    return list(dict.fromkeys(found)), True


def _result_texts(body):
    """Extract bounded text outputs from an opened tool result or request `tool_result` content."""
    if isinstance(body, dict):
        if body.get("kind") == "hash" and "sha256" in body:
            return []
        if body.get("kind") == "value" and "value" in body:
            body = body["value"]
    if isinstance(body, str):
        return [body[:findings_text.MAX_TEXT]]
    if isinstance(body, dict):
        direct = [body[k][:findings_text.MAX_TEXT] for k in ("stdout", "output") if isinstance(body.get(k), str)]
        if direct:
            return direct
    out = []
    findings_text._strings(body, out, findings_text.MAX_TEXT)
    return out


def _exchange_tool_outputs(records, opened_vault):
    """`(outputs_by_tcid, error_tcids)` from opened non-response `model.exchange` tool results
    (tailer transcript entries or gateway/provider request payloads), checking structured error flags only."""
    outputs, failed = {}, set()

    def record(tcid, content, is_error=False):
        if not isinstance(tcid, str) or not tcid:
            return
        if is_error:
            failed.add(tcid)
            return
        texts = _result_texts(content)
        if texts:
            outputs.setdefault(tcid, []).extend(texts)

    for r in records:
        e = r["event"]
        if (e["type"] != "model.exchange" or (e.get("data") or {}).get("phase") == "response"
                or e["run_seq"] not in opened_vault):
            continue
        body = opened_vault[e["run_seq"]]
        if findings_v2._tailer(body):
            msg = body["entry"].get("message")
            if isinstance(msg, dict):
                for b in msg.get("content") or ():
                    if isinstance(b, dict) and b.get("type") == "tool_result":
                        record(b.get("tool_use_id"), b.get("content"), b.get("is_error") is True)
            continue
        if not isinstance(body, dict):
            continue
        if isinstance(body.get("messages"), list):
            for m in body["messages"]:
                if not isinstance(m, dict):
                    continue
                if m.get("role") == "tool":
                    record(m.get("tool_call_id"), m.get("content"))
                if isinstance(m.get("content"), list):
                    for b in m["content"]:
                        if not isinstance(b, dict):
                            continue
                        if b.get("type") == "tool_result":
                            record(b.get("tool_use_id"), b.get("content"), b.get("is_error") is True)
                        elif isinstance(b.get("toolResult"), dict):
                            tr = b["toolResult"]
                            record(tr.get("toolUseId"), tr.get("content"), tr.get("status") == "error")
        if isinstance(body.get("input"), list):
            for item in body["input"]:
                if isinstance(item, dict) and str(item.get("type", "")).endswith("_output"):
                    record(item.get("call_id"), item.get("output"))
    return outputs, failed


@functools.lru_cache(maxsize=1)
def _git_commit_scopes():
    """Return `(root_scope, commit_scope)` from `policy2/grammars/git.json`, or `None` if missing/malformed."""
    try:
        table = grammar.table("git")
        cmds = table["commands"]
        root_f = cmds[""]["f"]
        commit_f = cmds["commit"]["f"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(root_f, dict) or not isinstance(commit_f, dict):
        return None
    return dict(root_f), {**commit_f, "-h": "--help", "--help": 0}


def _resolve_git_opt(scope, spelling, *, allow_prefix=True):
    """Resolve exact option or (when allowed) unique long-option prefix to `(canon, kind, negated)`."""
    spec = scope.get(spelling)
    if spec is None and allow_prefix and spelling.startswith("--"):
        matches = [opt for opt in scope if opt.startswith(spelling)]
        if len(matches) != 1:
            return None
        spelling = matches[0]
        spec = scope[spelling]
    if spec is None:
        return None
    if isinstance(spec, str) and spec.startswith(("-", "!")):
        negated = spec.startswith("!")
        canon = spec.lstrip("!")
        return canon, scope.get(canon, 0), negated
    return spelling, spec, False


def _has_git_commit(cmd):
    """Whether any simple command in `cmd` invokes `git commit` (excluding dry-run/short/long/porcelain/null/help)."""
    scopes = _git_commit_scopes()
    if scopes is None:
        return False
    root_scope, commit_scope = scopes
    for words in findings_text.simple_commands(cmd):
        prog, args, _ = findings_text.command_argv(words)
        if prog != "git":
            continue
        j, skipped_subcmd = 0, False
        while j < len(args) and args[j].startswith("-") and args[j] != "-":
            arg = args[j]
            if arg.startswith("--"):
                name, eq, _ = arg.partition("=")
                got = _resolve_git_opt(root_scope, name, allow_prefix=False)
                if got is None:
                    j += 1
                    continue
                if got[0] in _GIT_INFO_OPTS or (got[0] == "--exec-path" and not eq):
                    skipped_subcmd = True
                    break
                j += 2 if (got[1] == 1 and not eq) else 1
            else:
                idx, step = 1, 1
                while idx < len(arg):
                    got = _resolve_git_opt(root_scope, "-" + arg[idx], allow_prefix=False)
                    if got is None or got[0] in _GIT_INFO_OPTS:
                        skipped_subcmd = True
                        break
                    if got[1] == 1:
                        if idx + 1 >= len(arg):
                            step = 2
                        break
                    idx += 1
                if skipped_subcmd:
                    break
                j += step
        if skipped_subcmd or j >= len(args) or args[j] != "commit":
            continue
        rest, k, noncreate = args[j + 1:], 0, {}
        while k < len(rest):
            a = rest[k]
            if a == "--":
                break
            if a.startswith("--"):
                name, eq, _ = a.partition("=")
                got = _resolve_git_opt(commit_scope, name)
                if got is not None:
                    canon, kind, negated = got
                    if canon in _COMMIT_NONCREATE_OPTS:
                        noncreate[canon] = not negated
                    if kind == 1 and not eq:
                        k += 2
                        continue
                k += 1
                continue
            if a.startswith("-") and len(a) > 1:
                idx, step = 1, 1
                while idx < len(a):
                    got = _resolve_git_opt(commit_scope, "-" + a[idx])
                    if got is not None:
                        canon, kind, negated = got
                        if canon in _COMMIT_NONCREATE_OPTS:
                            noncreate[canon] = not negated
                        if kind == 1:
                            if idx + 1 >= len(a):
                                step = 2
                            break
                        if kind == "?" and idx + 1 < len(a):
                            # Optional values (-u, -S) are attached only; never consume the next word.
                            break
                    idx += 1
                k += step
                continue
            k += 1
        if not any(noncreate.values()):
            return True
    return False


def _commit_shas_from_texts(texts):
    """Extract git commit summary SHAs splitting strictly on `\\n` (never CR, U+0085, or U+2028)."""
    shas = []
    for text in texts:
        for raw_line in text.split("\n"):
            line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
            m = _GIT_COMMIT_LINE.match(line)
            if m:
                shas.append(m.group(1).lower())
    return shas


def _extract_run_commits(records, opened_vault):
    """Extract lowercase git commit SHAs named in executed, succeeded `git commit` calls whose
    arguments and outputs opened their signed commitments (`opened=True`).

    Relies on structured status (`decision != deny`, `tool.result.ok != False`, `is_error != True`) rather than
    text-failure heuristics so commit subjects or pre-commit lines mentioning failures/errors are never skipped.
    """
    folds, _ = held_calls(records)
    results_by_did = {r["event"]["data"]["decision_id"]: r for r in records
                      if r["event"]["type"] == "tool.result" and r["event"]["data"].get("decision_id")}
    exchange_outputs, exchange_fails = _exchange_tool_outputs(records, opened_vault)

    found = []
    for rec in records:
        e = rec["event"]
        if e["type"] != "policy.decision" or e.get("run_seq") in folds:
            continue
        d, seq = e.get("data") or {}, e["run_seq"]
        if d.get("decision") == "deny":
            continue
        rrec = results_by_did.get(d.get("decision_id"))
        if rrec is None or rrec["event"]["data"].get("ok") is False:
            continue
        dec_body = opened_vault.get(seq)
        if dec_body is None:
            continue
        cmd = findings_text.shell_command(dec_body)
        if cmd is None or not _has_git_commit(cmd):
            continue
        tcid = d.get("tool_use_id")
        res_seq = rrec["event"]["run_seq"]
        if tcid in exchange_fails or res_seq not in opened_vault:
            continue
        shas = _commit_shas_from_texts(_result_texts(opened_vault[res_seq]))
        if not shas and tcid in exchange_outputs:
            shas = _commit_shas_from_texts(exchange_outputs[tcid])
        found.extend(shas)
    return list(dict.fromkeys(found))


def _match_commits(run_shas, target_shas):
    """Return `(matched, unmatched)` in `target_shas` order where prefix length >= `MIN_COMMIT_SHA`."""
    hits, unmatched = [], []
    for target in target_shas:
        hit = None
        for rec in run_shas:
            if len(rec) >= MIN_COMMIT_SHA and len(target) >= MIN_COMMIT_SHA and (
                    target.startswith(rec) or rec.startswith(target)):
                hit = target if len(target) >= len(rec) else rec
                break
        if hit is not None:
            hits.append(hit)
        else:
            unmatched.append(target)
    return list(dict.fromkeys(hits)), list(dict.fromkeys(unmatched))


def _extract_opened_ws_paths(records, opened_vault):
    paths = []
    for rec in records:
        e, d = rec["event"], rec["event"].get("data") or {}
        if not (e["type"] == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list)):
            continue
        kept = opened_vault.get(e["run_seq"])
        kept_paths = kept.get("paths") if isinstance(kept, dict) else None
        if isinstance(kept_paths, list) and len(kept_paths) == len(d["changes"]):
            paths.extend(p for p in kept_paths if isinstance(p, str) and p)
    return paths


def _norm_rel(path):
    p = str(path).replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.rstrip("/")


def _rel(path, top):
    """The repository-relative path of `path` as a run recorded it (relative already, or absolute under the repository's
    `top`), or None for one outside the repository, one with `..` in it or one `top` cannot place."""
    p = _norm_rel(path)
    if not p:
        return None
    if os.path.isabs(p):
        real = os.path.realpath(p)
        if not top or not (real == top or real.startswith(top + os.sep)):
            return None
        p = os.path.relpath(real, top).replace(os.sep, "/")
    return None if ".." in p.split("/") else p


def _overlapping_files(ws_paths, pr):
    """The PR's files that any opened `workspace.effect` path names exactly, by repository-relative path."""
    names = {_rel(p, pr["top"]) for p in ws_paths if p}
    return [f for f in dict.fromkeys(_norm_rel(f) for f in pr["files"]) if f in names]


class Unverified(ValueError):
    """A run the card would rest on failed verification: exit 1, not a usage or read error."""


def _review(records, rep):
    """(view.review of a verified run's records, each held call's outcome)."""
    outcomes = {}
    return view.review(records, rep, "verified", outcomes), outcomes


def _match_runs_by_commits(r, cp, size, trust, target_shas, pr, match_label, tenant=None,
                           connect=None, config=None, data_dir=None, max_runs=MAX_SCAN_RUNS, say=None):
    """Scan up to `max_runs` newest eligible runs for the ones that are this PR's work: placed at its base or commits by
    their signed looks (`_positioned`; a run whose looks carry no `head` by the commit its own output names) and wrote a
    PR file. Fails closed on verification failures. One run naming a commit of the range is the match; with none, every
    placed run that wrote a PR file is linked (`{"files": [keys], "scan": ...}`); with none of those it fails closed
    too. A run placed at the PR's commits that wrote none of its files is listed through `say`, never linked."""
    ordered = sorted(
        ((run["seqs"][-1], key) for key, run in r.runs.items()
         if key[1] != SIGNER_RUN[1] and (tenant is None or key[0] == tenant)),
        reverse=True,
    )
    if not ordered:
        raise ValueError("no runs in store yet")

    # a run still open is scanned too (it is this PR's work if its looks say so): a packet is refused for it (build)
    to_scan, capped = ordered[:max_runs], len(ordered) > max_runs

    scanned_verified = skipped_uncovered = skipped_open = vault_unreadable = vault_unavailable = 0
    failed_runs, matches, overlaps, others = [], [], [], []

    for last_seq, (key_tenant, run_id) in to_scan:
        seqs = r.runs[(key_tenant, run_id)]["seqs"]
        covered = bisect.bisect_left(seqs, size)
        if not cp or covered == 0:
            skipped_uncovered += 1
            skipped_open += not {"run.final", "run.closing"} & cli._run_state(r, (key_tenant, run_id))[0]
            continue
        rep, code, _, records = view.check(r, key_tenant, run_id, cp[1], trust)
        if code != 0:
            failed_runs.append(run_id)
            continue
        scanned_verified += 1
        rv, outcomes = _review(records, rep)
        salts = {}
        opened_vault, all_vault, vault_status, vault_msg = _read_vault(records, connect, salts)
        if vault_status != "ok":
            vault_unreadable += 1
            if vault_status == "unavailable":
                vault_unavailable += 1
            continue
        hits, unmatched = _match_commits(_extract_run_commits(records, opened_vault), target_shas)
        me = {"records": records, "opened": opened_vault, "salts": salts}
        placed = _positioned(me, pr)
        if not _heads(records) and hits:   # a harness whose looks say no `head` (claude_code.LOOKS's do): as before, by
            placed = True                  # the commit its own output names; a packet can't be made of it (build)
        wrote = placed and _wrote_pr_file(me, pr)
        if placed and not wrote:   # at the PR's commits, but wrote none of its files: listed, never added silently
            others.append({"run_id": run_id, "state": rv["state"], "agent": _clean(rv["agent"] or "agent"),
                           "why": "wrote none of the PR's files"})
        elif hits and wrote:
            matches.append({
                "key": (key_tenant, run_id), "first_seq": seqs[0], "last_seq": last_seq, "covered": covered,
                "agent": _clean(rv["agent"] or "agent"), "state": rv["state"],
                "hits": hits, "unmatched": unmatched,
                "rep": rep, "records": records, "rv": rv, "outcomes": outcomes, "opened_vault": opened_vault,
                "all_vault": all_vault, "vault_status": vault_status, "vault_msg": vault_msg, "salts": salts,
            })
        elif wrote or pr["files"]:
            ov = _overlapping_files(_extract_opened_ws_paths(records, opened_vault), pr)
            if ov or wrote:   # a run is linked by where it worked; one that only names a PR path is a hint
                written, strong = _pr_files_written(me, pr) if wrote else (set(), set())
                overlaps.append({
                    "run_id": run_id, "agent": _clean(rv["agent"] or "agent"), "state": rv["state"],
                    "overlap": ov, "last_seq": last_seq, "key": (key_tenant, run_id), "tied": wrote,
                    "written": written, "strong": strong,
                })

    # per PR file, the strongest evidence links: a run placed only at the base, whose content isn't in the PR, is a
    # fallback for the files no in-range or content-matched run wrote; otherwise it is listed, never added
    strong_files = set().union(*(o["strong"] for o in overlaps))
    for o in [o for o in overlaps if o["tied"] and o["written"] and not o["strong"] and o["written"] <= strong_files]:
        overlaps.remove(o)
        others.append({"run_id": o["run_id"], "state": o["state"], "agent": o["agent"],
                       "why": f"at the PR's base; its last write of {_clean(', '.join(sorted(o['written'])[:3]))} is not "
                              "what any commit of the PR holds, and another run's is"})

    where = report.store_flags(config, data_dir, public=True)
    tflag = f" --tenant {shlex.quote(tenant)}" if tenant else ""
    if failed_runs:
        n = len(failed_runs)
        lines = [f"cannot match commits: {n} scanned run{'s' * (n != 1)} failed verification "
                 "(refusing to ignore runs whose records cannot be verified):"]
        for fid in failed_runs:
            lines.append(f"  - {fid} (inspect with: tracekit proof{where}{tflag} --run {shlex.quote(fid)})")
        raise Unverified("\n".join(lines))

    if scanned_verified == 0:
        notes = []
        if skipped_uncovered:
            notes.append(f"{skipped_uncovered} uncovered run{'s' * (skipped_uncovered != 1)} skipped (no checkpoint yet)")
        if capped:
            notes.append(f"scan stopped at {max_runs} newest eligible runs")
        tail = f" ({'; '.join(notes)})" if notes else ""
        why = ("; the run is still open: finish the session first, since the agent's own session can't write its packet "
               "before it ends, or pass --run ID to inspect a run" if skipped_open else
               "; a closed run is waiting for its checkpoint: wait a few seconds and rerun, or pass --run ID to inspect "
               "a run" if skipped_uncovered else "; pass --run ID to inspect a run")
        raise ValueError(f"no verified runs available to match {match_label}{tail}{why}")

    if vault_unavailable == scanned_verified:
        raise ValueError("cannot match commits: dev signer content vault is unavailable "
                         "(start it with `tracekit up --wait` or pass --run ID)")
    if vault_unreadable == scanned_verified:
        raise ValueError("cannot match commits: vault content was unreadable for all scanned verified runs "
                         "(enable content retention or pass --run ID)")

    scan_stats = {
        "scanned_verified": scanned_verified,
        "skipped_uncovered": skipped_uncovered, "capped": capped,
        "vault_unreadable": vault_unreadable,
    }
    caveats = []
    if capped:
        caveats.append(f"scan stopped at {max_runs} newest eligible runs (older runs not scanned)")
    if skipped_uncovered:
        caveats.append(f"{skipped_uncovered} uncovered run{'s' * (skipped_uncovered != 1)} skipped (no checkpoint yet)")
    if vault_unreadable:
        caveats.append(f"{vault_unreadable} verified run{'s' * (vault_unreadable != 1)} had unreadable vault content")

    for o in others[:MAX_OVERLAP_HINTS] if say else ():   # at the PR's commits, but nothing of the PR: never added silently
        say(f"also at this PR's base or commits, not included: run {o['run_id'][:12]} ({o['agent']}, {o['state']}; "
            f"{o['why']}); pass --run {o['run_id'][:12]} to include it")
    if len(matches) == 1:
        if say and caveats:
            say("; ".join(caveats))
        return {**matches[0], "scan": scan_stats}

    if len(matches) > 1:
        matches.sort(key=lambda m: m["first_seq"])
        lines = [f"{len(matches)} verified runs matched {match_label} (refusing to guess):"]
        for m in matches:
            commits_str = ", ".join(c[:7] for c in m["hits"])
            lbl = "commit" if len(m["hits"]) == 1 else "commits"
            lines.append(f"  - {m['key'][1]} ({m['agent']}, {m['state']}, matched {lbl} {commits_str})")
        run_flags = " ".join(f"--run {shlex.quote(m['key'][1])}" for m in matches)
        lines.append("Pass explicit --run flags to summarize them in order:")
        lines.append(f"  tracekit proof{where}{tflag} {run_flags}")
        if caveats:
            lines.append(f"Note: {'; '.join(caveats)}.")
        raise ValueError("\n".join(lines))

    if any(o["tied"] for o in overlaps):   # runs whose work is in the PR's files; one that only names the path is not
        if say and caveats:
            say("; ".join(caveats))
        return {"files": [o["key"] for o in sorted(overlaps, key=lambda o: o["last_seq"]) if o["tied"]],
                "scan": scan_stats}

    scan_desc = (f"scanned the {scanned_verified} newest verified runs (cap {max_runs})" if capped else
                 f"scanned {scanned_verified} verified run{'s' * (scanned_verified != 1)}")
    notes = [scan_desc]
    if skipped_uncovered:
        notes.append(f"{skipped_uncovered} uncovered run{'s' * (skipped_uncovered != 1)} skipped (no checkpoint yet)")
    if vault_unreadable:
        notes.append(f"{vault_unreadable} verified run{'s' * (vault_unreadable != 1)} had unreadable vault content")
    header = f"no verified run matched {match_label} ({'; '.join(notes)})."
    if overlaps:
        overlaps.sort(key=lambda o: (-len(o["overlap"]), -o["last_seq"]))
        lines = [header, "Recent verified runs with overlapping hook-reported workspace files, none of whose looks saw "
                 "this PR's base or commits (pass --run ID to name one yourself):"]
        for cand in overlaps[:MAX_OVERLAP_HINTS]:
            shown_f = ", ".join(_clean(p) for p in cand["overlap"][:4])
            if len(cand["overlap"]) > 4:
                shown_f += f", +{len(cand['overlap']) - 4} more"
            n = len(cand["overlap"])
            lines.append(f"  - {cand['run_id']} ({cand['agent']}, {cand['state']}, {n} overlapping file{'s' * (n != 1)}: {shown_f})")
        raise ValueError("\n".join(lines))
    raise ValueError(f"{header} No recent verified run had overlapping workspace files; pass --run ID to name a run explicitly.")


def build(cfg, run_ids=(), tenant=None, log_vkey=None, include_open=False, out_bundle=None,
          connect=None, config=None, data_dir=None, wait_s=None, say=None,
          commits=(), repo_dir=None, max_scan_runs=MAX_SCAN_RUNS, inputs=None, packet_out=None, open_prompts=False,
          note_out=False, notes_ref=None, pr_body=None):
    """Build the structured proof report for one or more runs from signer config `cfg`.

    Verifies every selected run first (`view.check`). A run that fails verification or has no checkpoint covering it
    returns only its verdict fields (never its records or vault content). `packet_out`: also write the reviewer's
    packet (`_write_packet`) there once every run verified; `note_out`: attach the same packet as a git note on the
    head commit of `commits` under `notes_ref` (default `refs/notes/tracekit`); `open_prompts` adds the prompts to its
    openings.
    """
    if packet_out and note_out:
        raise ValueError("pass packet_out or note_out, not both")
    if (packet_out or note_out) and connect is None:
        raise ValueError("cannot write a packet without retained content "
                         "(--config and --data-dir do not read the content vault; use --dev with the dev signer running)")
    if note_out and not commits:
        raise ValueError("--note-out needs --commits BASE..HEAD (or a commit SHA) to name the commit the note attaches to")
    full_notes_ref = _normalize_notes_ref(notes_ref, cwd=repo_dir) if note_out else None
    matching = bool(commits) and not run_ids   # runs named with --run are the author's choice: --commits then gives the PR
    if commits:
        _parse_commit_tokens(commits)
    if matching and connect is None:
        raise ValueError("cannot match commits without retained content "
                         "(--config and --data-dir do not read the content vault; use --dev with the dev signer running, or pass --run ID)")

    vkeys, trust_note = view.store_trust(cfg, log_vkey)
    match_meta, pr = None, None
    if matching:
        target_shas, _, match_label, pr = _resolve_commits(commits=commits, cwd=repo_dir)
        if packet_out:
            _without_packet(pr, packet_out)
        if note_out:
            _check_note_target_free(pr["head"], full_notes_ref, cwd=repo_dir)
        if not include_open:
            cli.recent_runs(cfg, tenant=tenant, wait_s=wait_s, say=say)
        keys = None
    else:
        keys = _select_runs(cfg, run_ids, tenant=tenant, include_open=include_open, wait_s=wait_s, say=say)
        link = {"by": "run", "strength": "weak", "why": "named by the author; nothing ties it to a PR"} if run_ids else \
            {"by": "newest", "strength": "weak", "why": "the newest finished run; nothing ties it to a PR"}
        if commits:   # --run with --commits: the runs are named, the PR is the range; the content decides how strong
            pr = _resolve_commits(commits=commits, cwd=repo_dir)[3]
            if packet_out:
                _without_packet(pr, packet_out)
            if note_out:
                _check_note_target_free(pr["head"], full_notes_ref, cwd=repo_dir)
        if out_bundle and len(keys) > 1:
            raise ValueError("--out writes one bundle; omit --out when passing multiple --run ids")

    results, graded = [], []
    with tempfile.TemporaryDirectory(prefix="tk-proof-") as tmp:
        trust = view.write_trust(os.path.join(tmp, "trust.json"), vkeys, cfg.get("witnesses") or ())
        r = view.reader(cfg)
        try:
            cp = r.checkpoint_latest()
            if cp and cp[0] > r.tree.size:
                r.close()
                r = view.reader(cfg)
                cp = r.checkpoint_latest()
            if cp:
                try:
                    size = checkpoint.open_note(cp[1], vkeys)[1]
                except checkpoint.NoteError as e:
                    raise ValueError(f"the store's newest checkpoint does not verify against the pinned log key ({e})") from None
            else:
                size = 0

            cached_match = None
            if matching:
                cached_match = _match_runs_by_commits(
                    r, cp, size, trust, target_shas, pr, match_label, tenant=tenant,
                    connect=connect, config=config, data_dir=data_dir, max_runs=max_scan_runs, say=say)
                if "files" in cached_match:
                    keys = cached_match["files"]
                    match_meta = {"by": "position", "commits": target_shas, "scan": cached_match["scan"],
                                  "source": "its signed looks saw the PR's base or a commit of its range"}
                    link = {"by": "position", "strength": "strong", "why": match_meta["source"]}
                    cached_match = None
                else:
                    keys = [cached_match["key"]]
                    match_meta = {
                        "by": "commits",
                        "commits": target_shas,
                        "matched_commits": cached_match["hits"],
                        "unmatched_commits": cached_match["unmatched"],
                        "source": _MATCH_SOURCE,
                        "scan": cached_match["scan"],
                    }
                    link = {"by": "commits", "strength": "strong", "why": _MATCH_SOURCE}

            for key_tenant, run_id in keys:
                seqs = r.runs[(key_tenant, run_id)]["seqs"]
                covered = bisect.bisect_left(seqs, size)
                if not cp or covered == 0:
                    results.append({"run_id": run_id, "tenant": key_tenant, "verdict": "pending",
                                    "integrity": "PENDING", "assurance": "none",
                                    "failure": "no checkpoint covers this run yet"})
                    continue

                tmp_bundle = os.path.join(tmp, f"{run_id}.tkb") if out_bundle else None
                if cached_match is not None and cached_match["key"] == (key_tenant, run_id) and not tmp_bundle:
                    rep, records = cached_match["rep"], cached_match["records"]
                    rv, outcomes = cached_match["rv"], cached_match["outcomes"]
                    opened_vault, all_vault = cached_match["opened_vault"], cached_match["all_vault"]
                    vault_status, vault_msg, salts = (cached_match["vault_status"], cached_match["vault_msg"],
                                                      cached_match["salts"])
                else:
                    rep, code, _, records = view.check(r, key_tenant, run_id, cp[1], trust, out=tmp_bundle)
                    if code != 0:
                        results.append({"run_id": run_id, "tenant": key_tenant, "verdict": "failed",
                                        "integrity": rep.integrity, "assurance": rep.assurance.split(";")[0],
                                        "failure": _failure_summary(rep, code)})
                        continue
                    if cached_match is not None and cached_match["key"] == (key_tenant, run_id):
                        rv, outcomes = cached_match["rv"], cached_match["outcomes"]
                        opened_vault, all_vault = cached_match["opened_vault"], cached_match["all_vault"]
                        vault_status, vault_msg, salts = (cached_match["vault_status"], cached_match["vault_msg"],
                                                          cached_match["salts"])
                    else:
                        rv, outcomes = _review(records, rep)
                        salts = {}
                        opened_vault, all_vault, vault_status, vault_msg = _read_vault(records, connect, salts)

                written_bundle = None
                if out_bundle and tmp_bundle and os.path.exists(tmp_bundle):
                    parent = os.path.dirname(os.path.abspath(out_bundle))
                    if parent:
                        os.makedirs(parent, exist_ok=True)
                    shutil.move(tmp_bundle, out_bundle)
                    written_bundle = os.path.basename(out_bundle)

                short_id = run_id[:12]
                bundle_label = written_bundle or f"run-{short_id}.tkb"
                where = report.store_flags(config, data_dir, public=True)
                tflag = f" --tenant {shlex.quote(key_tenant)}" if tenant else ""
                author_cmds = ([] if written_bundle else
                               [f"tracekit export --v2{where}{tflag} --run {shlex.quote(run_id)} -o {shlex.quote(bundle_label)}"])
                author_cmds.append(f"tracekit signer trust{where} -o trust.json")

                entry = {
                    **_entry(run_id, key_tenant, rv, len(seqs) - covered, records, opened_vault, all_vault,
                             vault_status, vault_msg),
                    "bundle": written_bundle,
                    "verify_commands": {
                        "reviewer": [f"tracekit verify {shlex.quote(bundle_label)} --trust <the base branch's trust.json>"],
                        "author": author_cmds,
                    },
                }
                if cached_match is not None and cached_match["key"] == (key_tenant, run_id):
                    entry["matched_commits"] = list(cached_match["hits"])
                    entry["unmatched_commits"] = list(cached_match["unmatched"])
                    entry["target_commit_count"] = len(target_shas)
                results.append(entry)
                graded.append(_graded(run_id, records, opened_vault, entry, rv, outcomes, salts))
            if packet_out or note_out:
                if len(graded) != len(results) or not graded:
                    raise Unverified("no packet written: a run did not verify")
                if len({x["tenant"] for x in results}) > 1:
                    raise ValueError("a packet holds the runs of one tenant; pass --tenant")
                if pr:
                    elsewhere = [g["run_id"] for g in graded if not _positioned(g, pr)]
                    if elsewhere:
                        raise ValueError(f"no packet written: run {', '.join(x[:12] for x in elsewhere)} is not this PR's "
                                         "work as its signed looks show (none saw the PR's base or a commit of its range: "
                                         "another repository's run, or one whose app doesn't record the repository "
                                         "position yet; only the hooks of Claude Code, Codex, Cursor, Gemini CLI, "
                                         "OpenCode, Kilo Code and Copilot CLI do). A packet holds only runs CI can "
                                         "place")
                still_open = [f"{x['run_id'][:12]} ({x['agent']})" for x in results if x["state"] != "final"]
                if still_open and not include_open:
                    closed = [x["run_id"][:12] for x in results if x["state"] == "final"]
                    raise ValueError(
                        f"no packet written: run {', '.join(still_open)} is still open. If it is another session, "
                        + (f"leave it out: pass --run {' --run '.join(closed)} (the closed runs) with the same --commits" if closed else
                           "wait for it to finish, or name the runs you mean with --run")
                        + "; if it is the session you are in, finish it first. Or pass --open to write it with the run "
                          "open, which a reviewer's gate fails")
                if packet_out:
                    card = _write_packet(packet_out, r, cp[1], trust, graded, results[0]["tenant"], pr,
                                         connect, open_prompts)
                else:
                    card, note_size = _write_note(pr["head"], full_notes_ref, r, cp[1], trust, graded,
                                                  results[0]["tenant"], pr, connect, open_prompts, cwd=repo_dir)
                    if say:
                        say(f"attached the packet ({note_size:,} bytes) as a note on {pr['head'][:12]} in "
                            f"{full_notes_ref}; push it: git push origin {full_notes_ref}")
                for line in _ci_would_fail(card) if say else ():
                    say(f"the reviewer's CI will fail this packet: {line}")
        finally:
            r.close()

    doc = {"marker": MARKER, "source": _source_label(cfg, config, data_dir), "trust": trust_note,
           "label": "an author-side summary, not evidence", "runs": results}
    if match_meta is not None:
        doc["match"] = match_meta
    if pr and graded:   # linked by where the work happened; a run named with --run that was elsewhere is no PR's
        foreign = [g["run_id"] for g in graded if not _positioned(g, pr)]
        link = ({"by": link["by"], "strength": "weak", "why": f"run{'s' * (len(foreign) != 1)} "
                 f"{', '.join(x[:12] for x in foreign)}: none of its looks saw the PR's base or a commit of its range "
                 "(another repository's, or its app doesn't record the repository position yet): the commit its own "
                 "output names, or the author's naming it, is all that ties it to this PR"} if foreign else
                {"by": link["by"], "strength": "strong", "why": _packet_link(graded, pr)["why"]})
    doc["link"] = link
    doc["findings"] = _grade(graded, [r for r in results if r["verdict"] != "verified"], pr, link, pr_body=pr_body)
    _attach_outside_evidence(doc, pr)
    if inputs is not None:
        inputs.extend(graded)
    return doc


def _sources(records):
    """What a run's record was captured from: the sources of its observed inputs, the hook's workspace scan, the
    transcript."""
    return sorted({str(x["event"]["data"].get("source")) for x in records if x["event"]["type"] == "input.observed"}
                  | {"hook workspace scan" for x in records if x["event"]["type"] == "ext"
                     and (x["event"].get("data") or {}).get("name") == "workspace.effect"}
                  | {"transcript" for x in records if x["event"]["type"] == "model.exchange"})


def _entry(run_id, tenant, rv, uncovered, records, opened_vault, all_vault, vault_status, vault_msg):
    """One verified run's summary (the card's per-run section), from its verified `records` and the content read for
    them. `vault_status` "packet": that content is the openings of a reviewer's packet, nothing more."""
    prompt, prompt_state = _extract_prompt(records, opened_vault, all_vault)
    packet = vault_status == "packet"
    return {
        "run_id": run_id, "short_id": run_id[:12], "tenant": tenant, "verdict": "verified",
        "integrity": rv["integrity"], "assurance": rv["assurance"],
        "assurance_label": _assurance_label(rv), "same_user": rv["same_user"],
        "anchoring": rv["anchoring"], "agent": _clean(rv["agent"] or "agent"), "state": rv["state"],
        "records": rv["records"], "uncovered": uncovered,
        "decisions": {k: rv["decisions"].get(k, 0) for k in ("allow", "flag", "ask", "deny")},
        "total_calls": sum(rv["decisions"].values()), "holds": dict(rv["holds"]),
        "permissions": dict(rv["permissions"]), "gaps": dict(rv["gaps"]),
        "gap_words": rv.get("gap_words", {}), "total_gaps": sum(rv["gaps"].values()),
        "prompt": prompt, "prompt_state": prompt_state,
        "commands": _extract_commands_and_checks(records, all_vault, packet),
        "workspace": _extract_workspace(records, opened_vault),
        "said_vs_did": (_said_result("uncheckable", _no_content_why(vault_status)) if packet else
                        _extract_said_vs_did(records, all_vault, vault_status)),
        "vault": {"status": vault_status, "detail": vault_msg}, "sources": _sources(records),
    }


def _graded(run_id, records, opened, entry, rv, outcomes, salts):
    """What `_grade` reads of one verified run. `salts`: run_seq -> the salt of each opened record, which opens the
    digests of the files a workspace effect names."""
    return {"run_id": run_id, "records": records, "opened": opened, "entry": entry, "review": rv, "outcomes": outcomes,
            "folds": held_calls(records)[0], "commands": entry["commands"], "salts": salts}


# The packet (docs/proof.md): `runs.tkb` (the linked runs' v2 bundle), `openings.json` (the content the findings use,
# each with its record's salt) and `proof.json` (the author's card). A reviewer's CI verifies the bundle against the base
# branch's trust.json, opens each opening against its record's signed commitment, and recomputes the card from those
# alone: nothing in the packet is trusted unless it verifies.
PACKET_RUNS, PACKET_OPENINGS, PACKET_CARD, PACKET_DIR = "runs.tkb", "openings.json", "proof.json", "runs"
DEFAULT_NOTES_REF = "refs/notes/tracekit"
NOTE_FORMAT = "tracekit.proof.note.v1"
NOTE_ENCODING = "zip+base64"
MAX_NOTE_WRITE_BYTES = 1 * 1024 * 1024        # 1 MiB encoded JSON note cap on write
MAX_NOTE_READ_BYTES = 2 * 1024 * 1024         # 2 MiB encoded JSON note cap on read
MAX_NOTE_ZIP_ENTRIES = 64                     # packet files ceiling inside a note
MAX_NOTE_ZIP_ENTRY_BYTES = 8 * 1024 * 1024    # 8 MiB uncompressed per zip member
MAX_NOTE_ZIP_TOTAL_BYTES = 16 * 1024 * 1024   # 16 MiB total uncompressed packet ceiling
_NOTE_ZIP_MEMBER = re.compile(r"^(?:runs\.tkb|openings\.json|proof\.json|runs/[0-9]{3}\.tkb)$")
_NOTE_REF_BAD = re.compile(r"(?:[\x00-\x20\x7f~^:?*\[\\]|//|\.\.|@\{)")
_CLAIM = {"missing": 0, "inconclusive": 1, "partial": 2, "present": 3}   # how much a finding's status claims


def _field(e):
    """What an opening of record `e` is called, or None for a record a packet does not open."""
    if e["type"] == "ext" and (e.get("data") or {}).get("name") == "workspace.effect":
        return "paths"
    return {"policy.decision": "args", "input.observed": "prompt"}.get(e["type"])


def _call_path(body):
    return next((body[k] for k in ("file_path", "path", "notebook_path") if isinstance(body.get(k), str)), None) \
        if isinstance(body, dict) else None


_CACHE_DIRS = frozenset(("__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis", ".tox", ".nox",
                         ".ipynb_checkpoints"))


def _in_cache(rel):
    """Whether repository-relative `rel` lies in a tool's cache directory (what a test run writes beside the work)."""
    return bool(rel) and not _CACHE_DIRS.isdisjoint(rel.split("/"))


def _wanted(run, pr, open_prompts):
    """The records of a verified run (`_graded`'s) a packet opens, which the author's vault has: every shell call's
    command, except one a secret rule fired on; the call of a file-writing tool only when its path, relative to the
    repository's top, is a PR file (its arguments are the content written, which the PR shows); a workspace effect only
    when every path it names is a PR file or in a tool's cache directory (one salt opens every digest in the record, and
    a small file's digest can be guessed: a test run's cache holds nothing to guess); a person's prompt only with
    `open_prompts`. Tool output is never opened: a check's outcome is its signed
    result's status."""
    files = {_norm_rel(f) for f in pr["files"]} if pr else set()
    top = pr["top"] if pr else None
    out = []
    for rec in run["records"]:
        e, d = rec["event"], rec["event"].get("data") or {}
        body = run["opened"].get(e["run_seq"])
        if body is None:
            continue
        if e["type"] == "policy.decision":
            if SECRET_RULES & set(d.get("rule_ids") or ()):
                continue
            path = _call_path(body)
            if (d.get("tool") in report.SHELL_TOOLS and findings_text.shell_command(body) is not None) or (
                    d.get("tool") in FILE_WRITERS and path and _rel(path, top) in files):
                out.append(rec)
        elif _field(e) == "paths":
            paths = body.get("paths") if isinstance(body, dict) else None
            if paths and all(isinstance(p, str) and (_rel(p, top) in files or _in_cache(_rel(p, top))) for p in paths):
                out.append(rec)
        elif open_prompts and view.is_person_prompt(d):
            out.append(rec)
    return out


def _verify_openings(runs, openings):
    """`(opened, dropped, salts)`: `opened` maps run_id -> {run_seq: content} for each opening of `openings` (the parsed
    openings.json) that opens its record's signed commitment under its salt, `salts` the same for the salts; `dropped`
    names each one that does not, with why. A salt opens its own record only, and a record is opened once."""
    by_seq = {rid: {r["event"]["run_seq"]: r for r in recs} for rid, recs in runs.items()}
    opened, dropped, salts = {}, [], {}
    for o in openings if isinstance(openings, list) else []:
        ok = isinstance(o, dict) and isinstance(o.get("run_id"), str) and type(o.get("run_seq")) is int
        rid, seq = (o["run_id"], o["run_seq"]) if ok else (str(o)[:40], -1)
        rec = by_seq.get(rid, {}).get(seq)
        why = ("malformed" if not ok else "no such record in the verified runs" if rec is None else
               "already opened" if seq in opened.get(rid, ()) else
               "not a field of that record" if o.get("field") != _field(rec["event"]) else
               "the record holds no commitment" if "commitment" not in cite(rec) else
               "the salt is not 64 hex digits" if not (isinstance(o.get("salt"), str) and _SALT.fullmatch(o["salt"])) else
               None if "content" in o and opens(rec, o["content"], o["salt"]) else
               "the content does not open the record's signed commitment")
        if why:
            dropped.append({"run_id": rid, "run_seq": seq, "why": why})
        else:
            opened.setdefault(rid, {})[seq] = o["content"]
            salts.setdefault(rid, {})[seq] = o["salt"]
    return opened, dropped, salts


def _packet_link(graded, pr):
    """The link CI can recompute: by position. With the PR's range given, a run that is in the card was placed (one of its
    signed looks saw the PR's base or a commit of the range), so the link is strong; with none, nothing ties the runs
    to a PR. (A commit named in a run's own output is not re-checkable: tool output is not opened.)"""
    if not pr:
        return {"by": "packet", "strength": "weak", "why": "no PR range was given, so nothing ties the runs to this PR"}
    return {"by": "position", "strength": "strong", "why": "each run's signed looks saw the PR's base or a commit of its "
            "range (the hook's word)"}


def _packet_card(runs, reps, openings, pr, pr_body=None):
    """The reviewer-side card of verified `runs` ({run_id: records}, `reps`: run_id -> the report of the bundle that
    held it) and a packet's `openings`: graded from the records and the openings that open their commitments, nothing
    else."""
    opened, dropped, salts = _verify_openings(runs, openings)
    graded, results = [], []
    for run_id, records in runs.items():
        rv, outcomes = _review(records, reps[run_id])
        got = opened.get(run_id, {})
        entry = {**_entry(run_id, None, rv, 0, records, got, {s: (c, True) for s, c in got.items()}, "packet", None),
                 "bundle": None, "verify_commands": {}}
        results.append(entry)
        graded.append(_graded(run_id, records, got, entry, rv, outcomes, salts.get(run_id, {})))
    foreign = []
    if pr:   # a run none of whose looks saw the PR's base or commits is not this PR's: graded out, never shown
        placed = [g for g in graded if _positioned(g, pr)]
        foreign = [g["run_id"] for g in graded if g not in placed]
        results = [x for x in results if x["run_id"] not in foreign]
        graded = placed
    packet = {"openings": sum(len(v) for v in opened.values()), "dropped": dropped, "claimed_more": [], "notes": [],
              "foreign": foreign}
    if not graded:
        bad = [{"run_id": PACKET_RUNS, "short_id": PACKET_RUNS, "tenant": None, "verdict": "failed",
                "integrity": "FAILED", "assurance": "none",
                "failure": "no run in the packet worked on this PR (none of its looks saw the PR's base or a commit of "
                           "its range): not this PR's work"}]
        return {"marker": MARKER, "source": "packet", "trust": "the base branch's trust.json", "mode": "reviewer",
                "label": "verified by CI against the pinned trust", "runs": bad, "link": None, "packet": packet,
                "findings": _grade([], bad, pr, None), "outside_evidence": []}
    link = _packet_link(graded, pr)
    return {"marker": MARKER, "source": "packet", "trust": "the base branch's trust.json", "mode": "reviewer",
            "label": "verified by CI against the pinned trust", "runs": results, "link": link, "packet": packet,
            "findings": _grade(graded, [], pr, link, dropped, pr_body=pr_body), "outside_evidence": []}


def _claimed_more(claimed, doc):
    """What the author's `proof.json` card (`claimed`) says that the recomputed `doc` does not support."""
    got = {f["id"]: f for f in doc["findings"]}
    out = []
    findings = claimed.get("findings") if isinstance(claimed, dict) else None
    for f in findings if isinstance(findings, list) else []:
        fid = f.get("id") if isinstance(f, dict) and isinstance(f.get("id"), str) else None
        if fid == "declaration":   # PR-level metadata outside the packet (author usually exports before opening the PR)
            continue
        mine = got.get(fid) if fid else None
        status, conf = (f.get("status"), f.get("confidence")) if mine else (None, None)
        if not (isinstance(status, str) and status in _CLAIM and isinstance(conf, str) and conf in CONFIDENCE):
            continue
        # a stronger status is more claimed; the confidence is compared only between findings of the same status
        if _CLAIM[status] > _CLAIM[mine["status"]] or (
                status == mine["status"] and CONFIDENCE.index(conf) > CONFIDENCE.index(mine["confidence"])):
            out.append(f"{mine['title']}: the author's card says {status} ({conf}), CI's says "
                       f"{mine['status']} ({mine['confidence']})")
    link = claimed.get("link") if isinstance(claimed, dict) else None
    if isinstance(link, dict) and link.get("strength") == "strong" and (doc.get("link") or {}).get("strength") != "strong":
        out.append(f"Link: the author's card says strong, CI's says {(doc.get('link') or {}).get('strength') or 'none'}")
    return out


def _read_json(path):
    """(parsed, None), or (None, why) when `path` is missing or not JSON."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f), None
    except OSError as e:
        return None, _clean(f"{os.path.basename(path)} could not be read ({e.strerror or type(e).__name__})")
    except (ValueError, RecursionError):   # not JSON, not UTF-8, or nested past what Python can read
        return None, f"{os.path.basename(path)} is not valid JSON"


def _bundles(packet_dir):
    """`(name, path)` of each bundle of the packet: `runs.tkb` (one run), else `runs/*.tkb` (several, one run each: a
    run-set bundle holds every run of the tenant, which a packet of two runs must not hand over). ValueError when
    there is none."""
    single = os.path.join(packet_dir, PACKET_RUNS)
    if os.path.isfile(single):
        return [(PACKET_RUNS, single)]
    many = os.path.join(packet_dir, PACKET_DIR)
    found = sorted(n for n in os.listdir(many) if n.endswith(".tkb")) if os.path.isdir(many) else []
    if not found:
        raise ValueError(f"{packet_dir} holds no {PACKET_RUNS} and no {PACKET_DIR}/*.tkb")
    return [(f"{PACKET_DIR}/{n}", os.path.join(many, n)) for n in found]


def build_from_packet(packet_dir, trust, commits=(), repo_dir=None, pr_body=None):
    """The reviewer-side card of the packet in `packet_dir`: `runs.tkb` verified offline against the trust config
    `trust` (a path), each opening verified against its record's signed commitment, and the card recomputed from those
    alone. A bundle that does not verify gives a FAILED card and grades nothing. `commits`: the PR's range, as for the
    author side (`base..head`), for the files it changed. Says so when `proof.json` claimed more than the records
    support."""
    from .why.import_v2 import bundle_records
    pr = _without_packet(_resolve_commits(commits=commits, cwd=repo_dir)[3], packet_dir) if commits else None
    runs, reps, bad = {}, {}, []
    for name, path in _bundles(packet_dir):
        try:
            got, rep, code = bundle_records(path, trust)
        except OSError as e:   # a directory, a file that cannot be read: a named failure, not a traceback
            bad.append({"run_id": name, "short_id": name, "tenant": None, "verdict": "failed", "integrity": "FAILED",
                        "assurance": "none", "failure": _clean(f"cannot read {name} ({e.strerror or type(e).__name__})")})
            continue
        if code != 0 or not got or any(rid in runs for rid in got):
            why = (_failure_summary(rep, code) if code else "the bundle holds no run" if not got else
                   "a run this packet already holds")
            bad.append({"run_id": name, "short_id": name, "tenant": None, "verdict": "failed",
                        "integrity": rep.integrity, "assurance": rep.assurance.split(";")[0], "failure": why})
            continue
        runs.update(got)
        reps.update({rid: rep for rid in got})
    if bad:
        return {"marker": MARKER, "source": "packet", "trust": "the base branch's trust.json", "mode": "reviewer",
                "label": "verified by CI against the pinned trust", "runs": bad, "link": None,
                "findings": _grade([], bad, pr, None), "outside_evidence": []}
    openings, why = _read_json(os.path.join(packet_dir, PACKET_OPENINGS))
    openings = (openings or {}).get("openings") if isinstance(openings, dict) else None
    doc = _packet_card(runs, reps, openings, pr, pr_body=pr_body)
    notes = doc["packet"]["notes"]
    if openings is None:
        notes.append(why or f"{PACKET_OPENINGS} holds no openings list: nothing was opened")
    claimed, why = _read_json(os.path.join(packet_dir, PACKET_CARD))
    if isinstance(claimed, dict) and isinstance(claimed.get("card"), dict):
        doc["packet"]["claimed_more"] = _claimed_more(claimed["card"], doc)
    else:
        notes.append(why or f"{PACKET_CARD} is not a card")
    # Reviewer mode reads outside git records directly from the checked-out commits, never from proof.json.
    if pr and all(r["verdict"] == "verified" for r in doc["runs"]):
        _attach_outside_evidence(doc, pr)
    return doc


def _write_packet(out_dir, reader, note, trust, graded, tenant, pr, connect, open_prompts):
    """Write the packet of the verified `graded` runs (one tenant) to `out_dir`. Reads each opening's content and salt
    from the dev signer's vault (a signed `content.accessed` naming this purpose), exports the runs, and computes
    `proof.json` from the exported records and these openings exactly as a reviewer's CI will. The packet is made in a
    directory beside `out_dir` and moved in only when whole, so a failure leaves an earlier packet as it was. A run's
    bundle is its own file (`runs/NNN.tkb` when there are several): a run-set bundle holds every run of the tenant."""
    out_dir = os.path.abspath(out_dir)
    os.makedirs(os.path.dirname(out_dir), exist_ok=True)
    stage = tempfile.mkdtemp(prefix=".tk-packet-", dir=os.path.dirname(out_dir))   # nothing is in place until all is made
    try:
        card = _stage_packet(stage, reader, note, trust, graded, tenant, pr, connect, open_prompts)
        os.makedirs(out_dir, exist_ok=True)
        for stale in (PACKET_RUNS, PACKET_DIR):   # the layout of an earlier packet of this directory
            old = os.path.join(out_dir, stale)
            if os.path.isdir(old):
                shutil.rmtree(old)
            elif os.path.lexists(old):
                os.unlink(old)
        for name in sorted(os.listdir(stage)):
            os.replace(os.path.join(stage, name), os.path.join(out_dir, name))
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return card


def _stage_packet(stage, reader, note, trust, graded, tenant, pr, connect, open_prompts,
                  purpose="tracekit proof --packet-out"):
    from .why.import_v2 import bundle_records
    runs, reps = {}, {}
    if len(graded) > 1:
        os.makedirs(os.path.join(stage, PACKET_DIR))
    for i, g in enumerate(graded):
        path = os.path.join(stage, PACKET_RUNS if len(graded) == 1 else f"{PACKET_DIR}/{i + 1:03d}.tkb")
        bundle_v2.export(reader, tenant, g["run_id"], note, path)
        got, rep, code = bundle_records(path, trust)
        if code != 0:
            raise ValueError(f"the exported bundle of run {g['run_id'][:12]} does not verify: {_failure_summary(rep, code)}")
        runs.update(got)
        reps.update({rid: rep for rid in got})
    openings, client = [], None
    try:
        client = connect()
        for g in graded:
            want, salts = _wanted(g, pr, open_prompts), {}
            by_seq = {r["event"]["run_seq"]: r for r in want}
            for seq, content, opened in vault_content(client, want, purpose, salts=salts):
                if opened:
                    openings.append({"run_id": g["run_id"], "run_seq": seq, "field": _field(by_seq[seq]["event"]),
                                     "content": content, "salt": salts[seq]})
    except (EvidenceAlert, RPCError, SignerUnavailable, Incompatible, OSError) as e:
        raise ValueError(f"cannot write the packet's openings: {_clean(str(e))}") from None
    finally:
        if client is not None:
            try:
                client.close()
            except OSError:
                pass
    card = _packet_card(runs, reps, openings, pr)
    for name, doc in ((PACKET_OPENINGS, {"format": 1, "openings": openings}), (PACKET_CARD, {"format": 1, "card": card})):
        bundle_v2.write_atomic(os.path.join(stage, name), json.dumps(doc, indent=1).encode("utf-8"))
    return card


def _short_notes_ref(full_ref):
    return full_ref.removeprefix("refs/notes/")


def _normalize_notes_ref(ref, cwd=None):
    """Validate and normalize `--notes-ref` to a full ref strictly under `refs/notes/`."""
    if ref is None:
        return DEFAULT_NOTES_REF
    text = str(ref)
    if not text or text.startswith("-") or _NOTE_REF_BAD.search(text) or text.endswith("/") or text.endswith("."):
        raise ValueError(f"invalid --notes-ref {ref!r}: expected a notes ref under refs/notes/ (e.g. tracekit)")
    if text.startswith("refs/"):
        if not text.startswith("refs/notes/") or len(text) <= len("refs/notes/"):
            raise ValueError(f"invalid --notes-ref {ref!r}: notes ref must live under refs/notes/")
        full = text
    else:
        if text.startswith("/") or text.startswith("."):
            raise ValueError(f"invalid --notes-ref {ref!r}: expected a notes ref under refs/notes/ (e.g. tracekit)")
        full = f"refs/notes/{text}"
    tail = full[len("refs/notes/"):]
    for seg in tail.split("/"):
        if not seg or seg.startswith(".") or seg.endswith(".") or seg.endswith(".lock"):
            raise ValueError(f"invalid --notes-ref {ref!r}: not a valid git ref name under refs/notes/")
    try:
        chk = _git_bytes(["check-ref-format", full], cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return full
    if chk.returncode != 0:
        raise ValueError(f"invalid --notes-ref {ref!r}: not a valid git ref name under refs/notes/")
    return full


def _check_note_target_free(commit, full_ref, cwd=None):
    """Verify `commit` exists in this repository and has no note on `full_ref` yet (refuse silent overwrite)."""
    try:
        rev = _git_bytes(["rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}"], cwd=cwd)
    except FileNotFoundError:
        raise ValueError("git not found; --note-out requires git") from None
    except subprocess.TimeoutExpired:
        raise ValueError("git rev-parse timed out") from None
    if rev.returncode != 0:
        raise ValueError(f"commit {commit[:12]} was not found in this git repository")
    try:
        existing = _git_bytes(["notes", f"--ref={full_ref}", "list", commit], cwd=cwd)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ValueError(f"cannot inspect git notes in {full_ref}: {_clean(str(e))}") from None
    if existing.returncode == 0 and existing.stdout.strip():
        short_ref = _short_notes_ref(full_ref)
        raise ValueError(f"commit {commit[:12]} already has a note in {full_ref}; remove it first with "
                         f"`git notes --ref={short_ref} remove {commit[:12]}`")


def _encode_packet_note(stage_dir, run_ids):
    """Pack a staged packet directory (`runs.tkb` or `runs/*.tkb`, `openings.json`, `proof.json`) into a deterministic
    UTF-8 JSON git note (`tracekit.proof.note.v1`)."""
    files = {}
    for root, _, names in os.walk(stage_dir):
        for name in sorted(names):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, stage_dir).replace(os.sep, "/")
            if not _NOTE_ZIP_MEMBER.fullmatch(rel):
                raise ValueError(f"unexpected file in staged packet: {rel}")
            with open(full, "rb") as f:
                files[rel] = f.read()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel in sorted(files):
            zf.writestr(bundle_v2.zip_entry(rel), files[rel])
    zip_bytes = buf.getvalue()
    envelope = {
        "format": NOTE_FORMAT,
        "runs": list(run_ids),
        "packet_sha256": hashlib.sha256(zip_bytes).hexdigest(),
        "encoding": NOTE_ENCODING,
        "packet": base64.b64encode(zip_bytes).decode("ascii"),
    }
    return (json.dumps(envelope, indent=1) + "\n").encode("utf-8")


def _write_note(commit, full_ref, reader, note, trust, graded, tenant, pr, connect, open_prompts, cwd=None):
    """Stage the packet, enforce `MAX_NOTE_WRITE_BYTES`, and attach it verbatim to `commit` on `full_ref`."""
    _check_note_target_free(commit, full_ref, cwd=cwd)
    with tempfile.TemporaryDirectory(prefix="tk-note-") as stage:
        card = _stage_packet(stage, reader, note, trust, graded, tenant, pr, connect, open_prompts,
                             purpose="tracekit proof --note-out")
        note_bytes = _encode_packet_note(stage, [g["run_id"] for g in graded])
    if len(note_bytes) > MAX_NOTE_WRITE_BYTES:
        raise ValueError(
            f"the proof note would be {len(note_bytes):,} bytes, over the {MAX_NOTE_WRITE_BYTES // (1024 * 1024)} MiB "
            f"note limit; use --packet-out DIR for large sessions so {full_ref} stays small"
        )
    try:
        blob = _git_bytes(["hash-object", "-w", "--stdin"], cwd=cwd, stdin=note_bytes)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ValueError(f"cannot write note blob to git object store: {_clean(str(e))}") from None
    if blob.returncode != 0:
        err = _clean(blob.stderr.decode("utf-8", "replace") or blob.stdout.decode("utf-8", "replace"))
        raise ValueError(f"git hash-object failed: {err}")
    blob_oid = blob.stdout.decode("utf-8", "replace").strip()
    try:
        add = _git_bytes(["notes", f"--ref={full_ref}", "add", "-C", blob_oid, commit], cwd=cwd)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise ValueError(f"cannot attach git note on {commit[:12]}: {_clean(str(e))}") from None
    if add.returncode != 0:
        err = _clean(add.stderr.decode("utf-8", "replace") or add.stdout.decode("utf-8", "replace"))
        if "already exists" in err.lower():
            short_ref = _short_notes_ref(full_ref)
            raise ValueError(f"commit {commit[:12]} already has a note in {full_ref}; remove it first with "
                             f"`git notes --ref={short_ref} remove {commit[:12]}`")
        raise ValueError(f"git notes add failed: {err}")
    return card, len(note_bytes)


def _note_failed_doc(reason, full_ref, head, pr):
    """FAILED reviewer card for a missing, unreadable, malformed, forged or misplaced git note (grades nothing)."""
    msg = f"note not backed by a verified run: {reason}"
    bad = [{
        "run_id": "note",
        "short_id": "note",
        "tenant": None,
        "verdict": "failed",
        "integrity": "FAILED",
        "assurance": "none",
        "failure": msg,
    }]
    return {
        "marker": MARKER,
        "source": "note",
        "note": {"ref": full_ref, "commit": head},
        "trust": "the base branch's trust.json",
        "mode": "reviewer",
        "label": "verified by CI against the pinned trust",
        "runs": bad,
        "link": None,
        "findings": _grade([], bad, pr, None),
        "outside_evidence": [],
    }


def _limit_label(n):
    return f"{n // (1024 * 1024)} MiB" if n >= 1024 * 1024 and n % (1024 * 1024) == 0 else f"{n:,} bytes"


def _validate_note_limits(entry_count, entry_bytes=0, total_bytes=0, *,
                          max_entries=MAX_NOTE_ZIP_ENTRIES,
                          max_entry_bytes=MAX_NOTE_ZIP_ENTRY_BYTES,
                          max_total_bytes=MAX_NOTE_ZIP_TOTAL_BYTES,
                          entry_name=None):
    """Validate note packet archive entry-count and uncompressed byte limits. Returns an error string or None."""
    if entry_count <= 0:
        return "note packet archive is empty"
    if entry_count > max_entries:
        return f"note packet archive has {entry_count} entries, over the {max_entries}-entry limit"
    if entry_bytes > max_entry_bytes:
        who = f" {entry_name!r}" if entry_name else ""
        return f"note packet entry{who} exceeds the {_limit_label(max_entry_bytes)} limit"
    if total_bytes > max_total_bytes:
        return f"note packet exceeds the {_limit_label(max_total_bytes)} uncompressed limit"
    return None


def _validate_note_entry_meta(name, *, is_dir=False, is_symlink=False, compress_type=zipfile.ZIP_DEFLATED, seen=()):
    """Validate one zip member's metadata before opening or extracting it. Returns an error string or None."""
    if is_dir:
        return f"note packet archive contains unexpected directory {name!r}"
    if is_symlink:
        return f"note packet archive contains disallowed symlink {name!r}"
    if compress_type != zipfile.ZIP_DEFLATED:
        return f"note packet entry {name!r} uses unsupported compression method {compress_type} (expected deflated)"
    if not _NOTE_ZIP_MEMBER.fullmatch(name):
        return f"note packet archive contains disallowed entry {name!r}"
    if name in seen:
        return f"note packet archive contains duplicate entry {name!r}"
    return None


def _extract_note_zip(zf, dst, *,
                      max_entries=MAX_NOTE_ZIP_ENTRIES,
                      max_entry_bytes=MAX_NOTE_ZIP_ENTRY_BYTES,
                      max_total_bytes=MAX_NOTE_ZIP_TOTAL_BYTES):
    """Strictly extract allowed deflated packet entries from zipfile-like `zf` into `dst`. Returns error string or None."""
    infos = zf.infolist()
    err = _validate_note_limits(len(infos), max_entries=max_entries,
                                max_entry_bytes=max_entry_bytes, max_total_bytes=max_total_bytes)
    if err is not None:
        return err
    seen, total = set(), 0
    for info in infos:
        name = info.filename
        err = _validate_note_entry_meta(
            name,
            is_dir=info.is_dir(),
            is_symlink=stat.S_ISLNK(info.external_attr >> 16),
            compress_type=info.compress_type,
            seen=seen,
        )
        if err is not None:
            return err
        seen.add(name)
        try:
            with zf.open(info, "r") as src:
                data = src.read(max_entry_bytes + 1)
        except (zipfile.BadZipFile, zlib.error, NotImplementedError, RuntimeError, EOFError, OSError):
            return f"cannot read note packet entry {name!r}"
        total += len(data)
        err = _validate_note_limits(len(infos), len(data), total,
                                    max_entries=max_entries,
                                    max_entry_bytes=max_entry_bytes,
                                    max_total_bytes=max_total_bytes,
                                    entry_name=name)
        if err is not None:
            return err
        out_path = os.path.join(dst, *name.split("/"))
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "wb") as out:
            out.write(data)
    has_single = PACKET_RUNS in seen
    has_many = any(n.startswith(f"{PACKET_DIR}/") for n in seen)
    if has_single and has_many:
        return f"note packet contains both {PACKET_RUNS} and {PACKET_DIR}/*.tkb"
    if not (has_single or has_many):
        return f"note packet holds no {PACKET_RUNS} and no {PACKET_DIR}/*.tkb"
    return None


def _extract_note_packet(raw, dst):
    """Parse an untrusted `tracekit.proof.note.v1` JSON blob, check `packet_sha256` and `runs`, and strictly extract
    its zip packet into `dst`. Returns `({"runs": [...]}, None)` on success, or `(None, error_str)` on any violation.
    """
    if len(raw) > MAX_NOTE_READ_BYTES:
        return None, f"note exceeds the {MAX_NOTE_READ_BYTES // (1024 * 1024)} MiB limit ({len(raw):,} bytes)"
    try:
        env = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, "note is not valid UTF-8 JSON"
    if not isinstance(env, dict):
        return None, "note envelope is not a JSON object"
    if env.get("format") != NOTE_FORMAT:
        return None, f"unsupported note format {env.get('format')!r} (expected {NOTE_FORMAT!r})"
    if env.get("encoding") != NOTE_ENCODING:
        return None, f"unsupported note encoding {env.get('encoding')!r} (expected {NOTE_ENCODING!r})"
    env_runs = env.get("runs")
    if (not isinstance(env_runs, list) or not env_runs
            or not all(isinstance(r, str) and r for r in env_runs)
            or len(set(env_runs)) != len(env_runs)):
        return None, "note envelope runs must be a non-empty list of unique run ids"
    digest = env.get("packet_sha256")
    if not (isinstance(digest, str) and _SALT.fullmatch(digest)):
        return None, "note envelope packet_sha256 must be 64 lowercase hex digits"
    encoded = env.get("packet")
    if not isinstance(encoded, str) or not encoded:
        return None, "note envelope holds no packet payload"
    try:
        zip_bytes = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError):
        return None, "note packet is not valid base64"
    actual_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    if not hmac.compare_digest(actual_sha256, digest):
        return None, "note packet_sha256 does not match the packet payload"
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), "r")
    except (zipfile.BadZipFile, OSError, ValueError):
        return None, "note packet is not a valid zip archive"
    with zf:
        err = _extract_note_zip(zf, dst)
    if err is not None:
        return None, err
    return {"runs": env_runs}, None


def build_from_note(trust, commits, notes_ref=None, repo_dir=None, pr_body=None):
    """The reviewer-side card from a git note on the head commit of `commits` in `notes_ref` (default
    `refs/notes/tracekit`). Treats the note and its JSON envelope as untrusted, checks `packet_sha256` and `runs`,
    strictly extracts deflated packet entries into a temp directory, and delegates verification and position
    re-linking to `build_from_packet` unchanged. Every missing, corrupt, forged or misplaced note returns a FAILED
    card ("note not backed by a verified run") that grades nothing.
    """
    full_ref = _normalize_notes_ref(notes_ref, cwd=repo_dir)
    if not commits:
        raise ValueError("--note needs --commits BASE..HEAD (or a commit SHA)")
    _, _, _, pr = _resolve_commits(commits=commits, cwd=repo_dir)
    head = pr["head"]

    try:
        ref_chk = _git_bytes(["rev-parse", "--verify", "--quiet", full_ref], cwd=repo_dir)
    except FileNotFoundError:
        raise ValueError("git not found; --note requires git") from None
    except subprocess.TimeoutExpired:
        return _note_failed_doc(f"git timed out checking {full_ref}", full_ref, head, pr)
    if ref_chk.returncode != 0:
        return _note_failed_doc(
            f"notes ref {full_ref} is not present in this repository "
            f"(fetch it first, e.g. git fetch origin +{full_ref}:{full_ref})",
            full_ref, head, pr,
        )

    try:
        listed = _git_bytes(["notes", f"--ref={full_ref}", "list", head], cwd=repo_dir)
    except (OSError, subprocess.TimeoutExpired) as e:
        return _note_failed_doc(f"cannot read {full_ref}: {_clean(str(e))}", full_ref, head, pr)
    blob_oid = listed.stdout.decode("utf-8", "replace").strip().split()[0] if (
        listed.returncode == 0 and listed.stdout.strip()) else ""
    if not blob_oid:
        return _note_failed_doc(
            f"no note on commit {head[:12]} in {full_ref} (if the commit was rebased or amended, re-attach it with "
            f"`tracekit proof --commits ... --note-out` or configure `notes.rewriteRef`)",
            full_ref, head, pr,
        )

    try:
        sized = _git_bytes(["cat-file", "-s", blob_oid], cwd=repo_dir)
        size = int(sized.stdout.decode("utf-8", "replace").strip()) if sized.returncode == 0 else -1
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return _note_failed_doc(f"cannot read note object size for commit {head[:12]}", full_ref, head, pr)
    if size < 0:
        return _note_failed_doc(f"cannot inspect note object for commit {head[:12]}", full_ref, head, pr)
    if size > MAX_NOTE_READ_BYTES:
        return _note_failed_doc(
            f"note on commit {head[:12]} is {size:,} bytes, over the {MAX_NOTE_READ_BYTES // (1024 * 1024)} MiB limit",
            full_ref, head, pr,
        )

    try:
        blob = _git_bytes(["cat-file", "blob", blob_oid], cwd=repo_dir)
    except (OSError, subprocess.TimeoutExpired) as e:
        return _note_failed_doc(f"cannot read note object for commit {head[:12]}: {_clean(str(e))}", full_ref, head, pr)
    if blob.returncode != 0:
        return _note_failed_doc(f"cannot read note object for commit {head[:12]}", full_ref, head, pr)

    with tempfile.TemporaryDirectory(prefix="tk-note-verify-") as tmp:
        meta, err = _extract_note_packet(blob.stdout, tmp)
        if err is not None:
            return _note_failed_doc(err, full_ref, head, pr)
        doc = build_from_packet(tmp, trust, commits=commits, repo_dir=repo_dir, pr_body=pr_body)

    doc["source"] = "note"
    doc["note"] = {"ref": full_ref, "commit": head}
    bad = [r for r in doc["runs"] if r["verdict"] != "verified"]
    if bad:
        for r in bad:
            if not str(r.get("failure") or "").startswith("note not backed by a verified run"):
                r["failure"] = f"note not backed by a verified run: {r.get('failure') or 'verification failed'}"
        doc["findings"] = _grade([], bad, pr, None)
        return doc
    packet_ids = {r["run_id"] for r in doc["runs"]} | set((doc.get("packet") or {}).get("foreign") or ())
    if set(meta["runs"]) != packet_ids:
        return _note_failed_doc("note runs list does not match the runs in the packet", full_ref, head, pr)
    return doc


def _attach_outside_evidence(doc, pr):
    """Attach capped local outside git records (never graded) to `doc`, recording any omitted commits."""
    recs, omitted = outside_git.read_commits_capped(pr["shas"], cwd=pr["cwd"]) if pr else ([], 0)
    doc["outside_evidence"] = recs
    if omitted:
        doc["outside_evidence_omitted_commits"] = omitted
    else:
        doc.pop("outside_evidence_omitted_commits", None)


def build_no_runs(commits=(), repo_dir=None, pr_body=None):
    """Opt-in reviewer-side 0-run card (no packet given): lists all seven findings, with the six run-backed findings
    inconclusive ("no packet given") and Declaration graded from `--commits` trailers and/or `--pr-body-file`."""
    pr = _resolve_commits(commits=commits, cwd=repo_dir)[3] if commits else None
    doc = {
        "marker": MARKER,
        "source": "no-runs",
        "trust": None,
        "mode": "reviewer",
        "label": "no packet given",
        "runs": [],
        "link": None,
        "findings": _grade_no_runs(pr, pr_body),
    }
    _attach_outside_evidence(doc, pr)
    return doc


def _ci_would_fail(card):
    """The lines that say why the reviewer's CI will fail `card` (the packet's own card, computed as CI computes it), or
    none when it passes."""
    lines = [f"{f['title']}: {f['summary']}" + (
        " (a command that carries a secret can't be opened: move the secret to an environment variable the shell "
        "reads, or CI will mark Tests missing)" if f["id"] == "tests" and re.search(r"shell calls? not opened", f["summary"])
        else "")
        for f in card["findings"] if _fails(f, "default")]
    return lines or ["the packet itself does not verify"] if failing(card) else []


def _finding(fid, title, status, confidence, summary, seqs=(), **detail):
    """One graded finding. `seqs`: (run_id, run_seq) of the signed records it rests on."""
    by_run = {}
    for rid, seq in seqs:
        by_run.setdefault(rid, set()).add(seq)
    return {"id": fid, "title": title, "status": status, "confidence": confidence, "summary": summary,
            "seqs": {rid: sorted(s)[:MAX_SEQS] for rid, s in by_run.items()}, **detail}


def _prompt_seqs(records):
    return [r["event"]["run_seq"] for r in records
            if r["event"]["type"] == "input.observed" and view.is_person_prompt(r["event"].get("data"))]


def _written(run, top):
    """`(changes, calls, writes, unnamed)` of a run (`_graded`'s), `top` the repository's top directory. `changes`: each
    change an opened `workspace.effect` names, in record order, as {path, rel (repository-relative or None), op, commit
    (its content digest's commitment), salt, ts, seq}; `calls`: `{rel: run_seq}` of the opened file-writing calls inside
    the repository; `writes`: `(run_seq of the call, its files)` for each write the signed records show, opened or not
    (an effect belongs to the call it was observed for, so a check's own side effects, such as a cache it wrote, come
    after nothing; the files are repository-relative paths, None where a path is outside the repository, and the whole
    is None where the paths were not opened); `unnamed`: effect records whose paths were not opened, `unopened` their
    `(time, run_seq)`."""
    changes, calls, writes, unnamed, unopened = [], {}, [], 0, []
    decided = {(r["event"].get("data") or {}).get("tool_use_id"): r["event"]["run_seq"] for r in run["records"]
               if r["event"]["type"] == "policy.decision"}
    for rec in run["records"]:
        e, d = rec["event"], rec["event"].get("data") or {}
        if e["type"] == "ext" and d.get("name") == "workspace.effect" and isinstance(d.get("changes"), list):
            kept = run["opened"].get(e["run_seq"])
            paths = kept.get("paths") if isinstance(kept, dict) else None
            named = isinstance(paths, list) and len(paths) == len(d["changes"])
            if d["changes"]:
                writes.append((decided.get(d.get("tool_call_id"), e["run_seq"]),
                               [_rel(p, top) for p in paths if isinstance(p, str)] if named else None))
            if named:
                for p, c in zip(paths, d["changes"]):
                    if isinstance(p, str) and p and isinstance(c, dict):
                        changes.append({"path": p, "rel": _rel(p, top), "op": c.get("op"), "ts": e.get("ts"),
                                        "commit": c.get("digest_commitment"), "salt": run["salts"].get(e["run_seq"]),
                                        "seq": e["run_seq"]})
            elif d["changes"]:
                unnamed += 1
                unopened.append((_ts(e), e["run_seq"]))
        elif e["type"] == "policy.decision" and d.get("tool") in FILE_WRITERS and d.get("decision") != "deny":
            p = _call_path(run["opened"].get(e["run_seq"]))
            rel = _rel(p, top) if p else None
            writes.append((e["run_seq"], [rel] if rel else None))   # a path that cannot be placed is an unsure write
            if rel:
                calls[rel] = e["run_seq"]
    return changes, calls, writes, unnamed, unopened


def _ts(event):
    try:
        return ts_seconds(event.get("ts"))
    except ValueError:
        return 0


def _times(run):
    """run_seq -> seconds since the epoch of each record of a run (0 for a time that cannot be read)."""
    out = {}
    for r in run["records"]:
        try:
            out[r["event"]["run_seq"]] = ts_seconds(r["event"].get("ts"))
        except ValueError:
            out[r["event"]["run_seq"]] = 0
    return out


def _blob(pr, commit, rel):
    """The bytes `rel` has at `commit`, None when that commit has no such file, "?" when git can't say."""
    cache = pr.setdefault("blobs", {})
    if (commit, rel) not in cache:
        try:
            tree = _run_cmd(["git", "ls-tree", commit, "--", rel], cwd=pr["cwd"])
            if tree.returncode != 0:
                cache[commit, rel] = "?"
            elif not tree.stdout.strip():
                cache[commit, rel] = None
            else:
                blob = subprocess.run(["git", "show", f"{commit}:{rel}"], cwd=pr["cwd"], capture_output=True,
                                      check=False, timeout=30)
                cache[commit, rel] = blob.stdout if blob.returncode == 0 else "?"
        except (OSError, subprocess.TimeoutExpired):
            cache[commit, rel] = "?"
    return cache[commit, rel]


def _head_digest(pr, rel, commit=None):
    """The `sha256:<hex>` digests a file's content at the PR's head (or `commit`) may have been written with, as a list:
    as stored, with LF line endings and with CRLF ones (git stores LF where an agent on Windows wrote CRLF). None when
    the commit has no such file, "?" when git can't say.
    lean: only whole-file LF/CRLF is tried, not mixed endings, a changed final newline or any other filter; add a
    variant here when a real checkout needs one."""
    blob = _blob(pr, commit or pr["head"], rel)
    return blob if blob is None or blob == "?" else _digests(blob)


def _digests(data):
    """`_head_digest`'s digests of the bytes `data`: as stored, with LF line endings and with CRLF ones."""
    return ["sha256:" + hashlib.sha256(v).hexdigest()
            for v in dict.fromkeys((data, data.replace(b"\r\n", b"\n"), re.sub(rb"\r?\n", b"\r\n", data)))]


def _content_matches(change, heads):
    """Whether a run's last signed change of a file left content the PR has (`heads`: `_head_digest`'s): True, False, or
    None when it cannot be told (no content digest, no salt, git can't say). The commitment is `HMAC(salt, digest)`,
    opened with the salt of the record that holds it."""
    if heads == "?":
        return None
    if heads is None:
        return change["op"] == "deleted"
    if change["op"] == "deleted":
        return False
    if not (change["commit"] and change["salt"]):
        return None
    try:
        salt = bytes.fromhex(change["salt"])
    except ValueError:
        return None
    return any(hmac.compare_digest(change["commit"], "hmac-sha256:" + hmac.new(salt, d.encode(), "sha256").hexdigest())
               for d in heads)


def _heads(records):
    """The repository HEADs a run's signed looks saw (`head` of each ext workspace.effect): where its work happened."""
    return {(r["event"].get("data") or {}).get("head") for r in records
            if r["event"]["type"] == "ext" and (r["event"].get("data") or {}).get("name") == "workspace.effect"} - {None}


def _wrote_pr_file(run, pr, strict=False):
    """Whether a run (`_graded`'s, or its `records`, `opened` and `salts`) wrote a file the PR changes: a signed change
    or an opened file-writing call of its path. `strict`: its last signed change of one has the content the PR's head has.
    With no PR file list there is nothing to compare, so it did."""
    files = {_norm_rel(f) for f in pr["files"]} - {""}
    if not files:
        return True
    changes, calls = _written(run, pr["top"])[:2]
    last = {c["rel"]: c for c in changes if c["rel"] in files}
    if strict:
        return any(_content_matches(c, _head_digest(pr, rel)) is True for rel, c in last.items())
    return bool(last) or any(rel in files for rel in calls)


def _pr_files_written(run, pr):
    """`(written, strong)`: the PR files a placed run wrote, and those it wrote with the PR's own evidence: one of its
    looks saw a commit of the range, or its last write of the file is content some commit of the range holds.
    lean: the newest 50 commits of the range are compared; raise it when a real PR needs more."""
    files = {_norm_rel(f) for f in pr["files"]} - {""}
    changes, calls = _written(run, pr["top"])[:2]
    last = {c["rel"]: c for c in changes if c["rel"] in files}
    written = set(last) | (set(calls) & files)
    if any(h.startswith(s) for h in _heads(run["records"]) for s in pr["shas"]):
        return written, written
    return written, {rel for rel, c in last.items()
                     if any(_content_matches(c, _head_digest(pr, rel, s)) is True for s in pr["shas"][-50:])}


def _ancestor(sha, base, pr):
    """Whether commit `sha` is an ancestor of `base` in the PR's repository (git can't say, or `sha` is no commit: no)."""
    if not _HEX_SHA.fullmatch(sha):
        return False
    try:
        return _run_cmd(["git", "merge-base", "--is-ancestor", sha, base], cwd=pr["cwd"]).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _positioned(run, pr):
    """Whether a run's work happened on this PR (`run`: `_graded`'s, or its `records`, `opened` and `salts`): one of its
    signed looks saw the PR's base commit or a commit of its range (`pr["places"]`). A look before any commit (for a range
    holding the repository's first commit) or at an ancestor of the base (the branch was rebased since) counts only
    together with a last write of a PR file that has the head's content. Nothing else links a run to a PR: content is
    shared across repositories and sessions (an empty file, a deleted one, `3.12`). The hook's word (the look's `head`);
    a run whose looks carry none (an older hook, a walk outside git) cannot be placed."""
    heads = _heads(run["records"])
    if any(h.startswith(p) for h in heads for p in pr["places"]):   # a place may be a short SHA the author typed
        return True
    older = pr["root"] and "(initial)" in heads or any(_ancestor(h, b, pr) for h in sorted(heads)
                                                       for b in pr.get("bases", ()))
    return bool(older) and _wrote_pr_file(run, pr, strict=True)


_FILE_EXTS = frozenset(("py", "js", "ts", "tsx", "jsx", "mjs", "cjs", "go", "rs", "rb", "java", "kt", "swift", "c", "h",
                        "cc", "cpp", "hpp", "cs", "php", "sh", "bash", "sql", "md", "rst", "txt", "json", "yaml", "yml",
                        "toml", "ini", "cfg", "lock", "xml", "html", "css", "scss", "vue", "svelte", "env", "csv", "ipynb"))


def _named_files(text, extra_exts=()):
    """The files a prompt names: a dotted word counts only as a file when its extension is a common one or one a PR file
    has (`2.32.3`, `3.12` and `calc.add` are a version and a function)."""
    fit = taskfit._prompt(text)
    return sorted(n for n in fit["files"] | fit["paths"]
                  if "." not in n or "/" in n or n.rsplit(".", 1)[1].lower() in _FILE_EXTS | set(extra_exts))


def _ask_finding(runs):
    """The request was captured: a person's prompt (the hook's trusted `<agent>:UserPromptSubmit`) or one a program sent
    (`<agent>:sdk:UserPromptSubmit`, an SDK's own source of that name). A run with neither reports no prompts, which is
    not a missing request: an SDK or framework run may simply not say."""
    asked = [(r["run_id"], x["event"]["run_seq"], view.is_person_prompt(x["event"]["data"])) for r in runs
             for x in r["records"] if x["event"]["type"] == "input.observed" and _is_prompt(x["event"].get("data"))]
    if not asked:
        return _finding("ask", "Ask", "inconclusive", "medium",
                        "no prompt record was captured (an SDK or framework run may not report one)")
    seqs = [(rid, seq) for rid, seq, _ in asked]
    opened = sum(seq in r["opened"] for r in runs for rid, seq, _ in asked if rid == r["run_id"])
    by_program = sum(not person for _, _, person in asked)
    return _finding("ask", "Ask", "present", "high", f"{len(seqs)} signed prompt record{'s' * (len(seqs) != 1)}"
                    + (f" ({by_program} sent by a program through an SDK)" if by_program else "") + "; "
                    + ("text opened against its commitment" if opened else "text not opened"), seqs)


def _is_prompt(data):
    """A trusted observed input whose source names a prompt: the hook's, or a program's through an SDK."""
    return (data or {}).get("trust") == "trusted" and str((data or {}).get("source") or "").endswith(":UserPromptSubmit")


def _scope_finding(runs, pr):
    """The PR's files against what the runs last wrote: a file counts as written by a run only when the run's last
    signed change of it has the content digest the PR's head has (the content is what the run wrote); a run's file
    outside the PR is listed, as is a PR file no run wrote."""
    if pr is None:
        return _finding("scope", "Scope", "inconclusive", "low", "no PR file list (pass --commits)")
    files = list(dict.fromkeys(_norm_rel(f) for f in pr["files"] if _norm_rel(f)))
    if not files:
        return _finding("scope", "Scope", "inconclusive", "medium", "the PR changes no files")
    inpr, last, calls, unnamed, outside, unop = set(files), {}, {}, 0, set(), {}
    packet = all(r["entry"]["vault"]["status"] == "packet" for r in runs)
    for r in runs:
        changes, called, _, un, unop[r["run_id"]] = _written(r, pr["top"])
        unnamed += un
        for c in changes:
            last[r["run_id"], c["rel"]] = c   # in record order: the last one stays
            if c["rel"] not in inpr:
                outside.add(c["rel"] or _norm_rel(c["path"]))
        calls.update({f: (r["run_id"], s) for f, s in called.items()})
    if not last and not calls:
        if packet:
            # a packet that names no file a run wrote does not show the PR is the run's work (a decoy run's packet)
            return _finding("scope", "Scope", "missing", "medium", "the packet opens no file any run wrote, so nothing "
                            "shows the PR's files are what a run wrote")
        return _finding("scope", "Scope", "inconclusive", "medium",
                        "no workspace effect or file-writing call path was opened, so what the runs wrote is unknown")
    state, seqs, later = {}, [], {}
    for f in files:
        mine = [(rid, c) for (rid, rel), c in last.items() if rel == f]
        if not mine:   # a file-writing call names it but no look has its content: written, not comparable
            state[f] = "unchecked" if f in calls else "unwritten"
            continue
        verdicts = [_content_matches(c, _head_digest(pr, f)) for _, c in mine]
        state[f] = "matched" if True in verdicts else "different" if False in verdicts else "unchecked"
        if state[f] == "different":
            later[f] = sum(k > (_ts({"ts": c["ts"]}), c["seq"]) for rid, c in mine for k in unop[rid])
        seqs += [(rid, c["seq"]) for (rid, c), v in zip(mine, verdicts) if v]
    by = {s: [f for f in files if state[f] == s] for s in ("matched", "different", "unchecked", "unwritten")}
    named = sorted({n for r in runs for s in _prompt_seqs(r["records"]) if isinstance(r["opened"].get(s), str)
                    for n in _named_files(r["opened"][s], {f.rsplit(".", 1)[1].lower() for f in files if "." in f})})
    not_in_pr = [n for n in named if not any(f.lower().endswith(n.lower()) for f in files)]
    status = ("present" if len(by["matched"]) == len(files) else "partial" if by["matched"] else
              "inconclusive" if by["unchecked"] and not by["different"] else "missing")
    conf = "high" if not unnamed and not by["unchecked"] else "medium"
    bits = [f"{len(by['matched'])} of {len(files)} PR files hold what a run last wrote"]
    after_ours = [f for f in by["different"] if later.get(f)]   # a record the packet does not open came after the write
    for fs, words in (
            ([f for f in by["different"] if f not in after_ours],
             "{} is not what a run last wrote: it was changed after the agent's last write, by someone or something "
             "else (check that change)"),
            (after_ours, "{} is not what a run last wrote: a later call of the agent's own (a formatter, say) may have "
                         "changed it"),
            (by["unchecked"], "{} could not be compared (the run's record of it has no content digest)"),
            (by["unwritten"], ("{} may be written by a run, not opened" + (" (the same look named other paths)"
                                                                             if packet else ""))
             if unnamed else "no run wrote {}")):
        if fs:
            bits.append(words.format(", ".join(_code(f) for f in fs[:MAX_FILES])))
    if any(later.values()):
        n = sum(later.values())
        bits.append(f"{n} later record{'s' * (n != 1)} the packet does not open may be what changed it")
    outside -= _ignored(pr, sorted(outside))
    if outside:
        bits.append(f"{len(outside)} file{'s' * (len(outside) != 1)} written outside the PR: "
                    + ", ".join(_code(f) for f in sorted(outside)[:MAX_FILES]))
    if unnamed:
        bits.append(f"{unnamed} workspace record{'s' * (unnamed != 1)} not opened (naming files outside the PR)")
    if not_in_pr:
        bits.append("the ask names " + ", ".join(_code(f) for f in not_in_pr) + ", which the PR does not change")
    return _finding("scope", "Scope", status, conf, "; ".join(bits), seqs, unwritten=by["unwritten"],
                    different=by["different"], unchecked=by["unchecked"], outside=sorted(outside),
                    named_not_in_pr=not_in_pr)


def _unopened_shell(run):
    """The run_seq of each signed decision of a shell tool with arguments committed to and no opened content: a call
    whose command nobody can read, so a check may be among them. A call a secret rule fired on is left out of a packet on
    purpose (its text is the secret), not held back."""
    return [r["event"]["run_seq"] for r in run["records"]
            if r["event"]["type"] == "policy.decision" and r["event"]["data"].get("args_commitment")
            and not SECRET_RULES & set(r["event"]["data"].get("rule_ids") or ())
            and r["event"]["data"].get("tool") in report.SHELL_TOOLS and r["event"]["run_seq"] not in run["opened"]
            and r["event"]["run_seq"] not in run["folds"]]


def _refs(seqs, limit=MAX_SEQS_SHOWN):
    return ", ".join(map(str, seqs[:limit])) + (f", +{len(seqs) - limit} more" if len(seqs) > limit else "")


def _tests_finding(runs, pr=None):
    shell, unread, seqs, unopened, ukeys = 0, 0, [], [], []
    files ={_norm_rel(f) for f in pr["files"]} if pr else None
    checks, writes, unsure = [], [], []   # ((time, run_seq), fam, status); the key of a write that could touch a PR file
    for r in runs:
        cmds, at = r["commands"], _times(r)
        shell += cmds["shell_total"]
        unread += sum(cmds["unreadable_tools"].values()) + sum(cmds["redacted_tools"].values())
        unopened += [(r["run_id"], s) for s in _unopened_shell(r)]
        ukeys += [(at.get(s, 0), s) for s in _unopened_shell(r)]
        for c in cmds["check_runs"]:
            checks.append(((at.get(c["seq"], 0), c["seq"]), c["fam"], c["status"], c["why"]))
            seqs.append((r["run_id"], c["seq"]))
        for call, rels in _written(r, pr["top"] if pr else None)[2]:
            key = (at.get(call, 0), call)
            if files is None or rels is not None and files & set(rels):
                writes.append(key)   # with no PR file list every write counts; else only a write of a PR file
            elif rels is None:
                unsure.append(key)   # a write whose files were not opened: it may be a PR file
    ran, last_ok, last_why = {}, {}, {}
    for key, fam, status, why in sorted(checks):   # the checks of every linked run, in the order they happened
        ran.setdefault(fam, []).append(status)
        last_why[fam] = why
        if status == "passed":
            last_ok[fam] = key
    stale = [fam for fam, key in last_ok.items() if any(w > key for w in writes)]
    doubt = [fam for fam, key in last_ok.items() if any(w > key for w in unsure)]
    named = (f"{len(unopened)} shell call{'s' * (len(unopened) != 1)} not opened (records "
             f"{_refs([s for _, s in unopened])}): a check may be among them") if unopened else ""
    # a command left out of a packet is evidence held back unless a test the card shows ran after it: it could be the
    # test that failed, or the write the checks never saw (a later lint proves neither). Only that, and a failed or
    # unknown check, fails the default gate. The effects of an unopened call are no mark it is compared with.
    last_test = max((k for k, fam, _, _ in checks if fam == "test"), default=None)
    held_back = any(last_test is None or k > last_test for k in ukeys)
    in_packet = bool(unopened) and all(r["entry"]["vault"]["status"] == "packet" for r in runs)
    if not ran:
        if shell and not unread:
            return _finding("tests", "Tests", "missing", "medium", "shell calls were captured and no test, lint or build ran")
        if in_packet:
            return _finding("tests", "Tests", "missing", "medium", "no test, lint or build is visible in the packet; "
                            f"{len(unopened)} shell call{'s' * (len(unopened) != 1)} not opened: a check may be among "
                            "them", unopened, **({"gate": True} if held_back else {}))   # the records are the finding's own
        if not unread:
            return _finding("tests", "Tests", "inconclusive", "low", "no shell command ran, so no check could be seen")
        return _finding("tests", "Tests", "inconclusive", "low", "no shell command was opened, so no check could be seen "
                        f"({unread} call{'s' * (unread != 1)} with arguments not opened)")
    last = {fam: st[-1] for fam, st in ran.items()}
    word = ", ".join(f"{fam} {st}" for fam, st in last.items())
    failed = [fam for fam, st in last.items() if st != "passed"]
    if any(st == "unknown" for st in last.values()):
        whys = dict.fromkeys(last_why[fam] for fam, st in last.items() if st == "unknown")
        word += "; an outcome is unknown: " + "; ".join(whys)
    if stale:
        word += "; files were written after the last passing " + ", ".join(sorted(set(stale)))
    if doubt:
        word += ("; writes whose files were not opened came after the last passing " + ", ".join(sorted(set(doubt)))
                 + " and may be PR files")
    if unread:   # an unopened shell call may be a check that failed, or one that ran after these
        word += "; " + (named or f"{unread} call{'s' * (unread != 1)} with arguments not opened")
    gate = held_back and in_packet or any(st in ("failed", "unknown") for st in last.values())
    if held_back and in_packet:   # no test is shown after the evidence held back: no claim that one passed
        return _finding("tests", "Tests", "missing", "medium", "no test shown ran after the last command the packet "
                        f"does not open: {named}; the checks the packet shows ran before it", seqs, last=last,
                        stale=sorted(set(stale)), gate=True)
    return _finding("tests", "Tests", "partial" if failed or stale else "present",
                    "medium" if unread or doubt else "high", word + " (outcome is the signed result status)",
                    seqs, last=last, stale=sorted(set(stale)), **({"gate": True} if gate else {}))


def _people_finding(runs):
    held = sum(r["entry"]["decisions"]["ask"] for r in runs)
    kinds = collections.Counter()
    answered = set()
    for r in runs:
        for a in r["review"]["approvals"]:
            if a["tool_use_id"] in answered:
                continue
            answered.add(a["tool_use_id"])
            kinds["an agent approver (model output)" if a["approver"].startswith("agent ") else
                  "the run's own user (self-approved: the dev signer can't tell you from your agent)"
                  if a["self_approved"] else "a person"] += 1
    in_app = sum(n for r in runs for o, n in r["entry"]["holds"].items() if o.startswith("allowed by you in "))
    if in_app:   # answered in the app's own prompt: the app's word, recorded in place of the signer's approval
        kinds["the app's own prompt (its word)"] += in_app
    unanswered = max(held - sum(kinds.values()), 0)
    seqs = [(r["run_id"], s) for r in runs for s in _prompt_seqs(r["records"])[1:]]
    after = len(seqs)   # each run's own first prompt is its ask, not a later prompt
    bits = [f"{after} prompt{'s' * (after != 1)} after " + ("the first" if len(runs) == 1 else "each run's first")]
    if held:
        bits.append(f"{held} held call{'s' * (held != 1)}: " + ", ".join(
            [f"{n} answered by {k}" for k, n in kinds.items()] + ([f"{unanswered} unanswered"] if unanswered else [])))
    else:
        bits.append("no held calls")
    # an answer by the run's own user or in the app is a person's word as far as the record goes; an agent's, or none, is not
    status = "partial" if kinds["an agent approver (model output)"] or unanswered else "present"
    return _finding("people", "People", status, "high", "; ".join(bits), seqs, prompts_after_first=after,
                    held=held, answered=dict(kinds), unanswered=unanswered)


def _record_finding(runs, link, dropped=()):
    gaps, uncovered, sources = collections.Counter(), 0, set()
    for r in runs:
        gaps.update(r["entry"]["gaps"])
        uncovered += r["entry"]["uncovered"]
        sources |= set(r["entry"]["sources"])
    n = len(runs)
    bits = [f"verified {n} run{'s' * (n != 1)}" + (f"; {sum(gaps.values())} gaps (" + ", ".join(
        f"{_code(k)} {v}" for k, v in gaps.items()) + ")" if gaps else "; no gaps")]
    if uncovered:
        bits.append(f"{uncovered} newer records not covered by a checkpoint")
    still_open = [r["run_id"][:12] for r in runs if r["entry"]["state"] != "final"]
    if still_open:
        bits.append(f"run{'s' * (len(still_open) != 1)} {', '.join(_code(x) for x in still_open)} still open when "
                    "exported: what the agent did after is not in it")
    if any(r["entry"]["same_user"] for r in runs):
        bits.append("same-user signer")
    bits.append(f"linked by {link['by']}" + (f" ({link['strength']})" if link["strength"] != "strong" else ""))
    if dropped:
        bits.insert(0, f"FAILED: {len(dropped)} opening{'s' * (len(dropped) != 1)} did not open "
                       f"{'its' if len(dropped) == 1 else 'their'} signed commitment")
    return _finding("record", "Record", "partial" if gaps or uncovered or dropped or still_open else "present", "high",
                    "; ".join(bits),
                    gaps=dict(gaps), sources=sorted(sources), **({"failed": True} if dropped else {}),
                    **({"gate": True} if still_open else {}))


def _policy_finding(runs):
    by_rule, ended, ran_anyway = collections.Counter(), collections.Counter(), 0
    seqs = []
    for r in runs:
        for rec in r["records"]:
            e, d = rec["event"], rec["event"].get("data") or {}
            if e["type"] == "policy.decision" and d.get("decision") in ("deny", "ask") and e["run_seq"] not in r["folds"]:
                by_rule[(d["decision"], ", ".join(d.get("rule_ids") or ["no rule"]))] += 1
                seqs.append((r["run_id"], e["run_seq"]))
        ended.update(r["outcomes"].values())
        ran_anyway += sum(" · ran anyway" in o for o in r["outcomes"].values()) \
            + r["entry"]["permissions"].get("blocked · ran anyway", 0)
    if not by_rule:
        return _finding("policy", "Policy", "present", "high", "no call was denied or held")
    rules = ", ".join(f"{'denied' if k == 'deny' else 'held'} by {_code(rule)} ({n})"
                      for (k, rule), n in sorted(by_rule.items()))
    ends = ", ".join(f"{n} {_code(o)}" for o, n in sorted(ended.items()))
    return _finding("policy", "Policy", "partial" if ran_anyway else "present", "high",
                    rules + (f"; holds ended: {ends}" if ends else "") + (f"; {ran_anyway} ran anyway" if ran_anyway else ""),
                    seqs, rules={f"{k}:{rule}": n for (k, rule), n in sorted(by_rule.items())}, ended=dict(ended))


def _declaration_finding(runs, pr=None, scope=None, pr_body=None):
    """Compare structured AI-assistance declarations (PR body checkboxes and git commit trailers) against verified
    linked runs. Emits fixed labels only (never raw PR body text or raw trailer values) and never sets `gate` or
    `failed`, so it never fails the default gate."""
    checked_body = pr_body is not None
    body_decl = _parse_pr_body_declarations(pr_body) if checked_body else {"ai": False, "no_ai": False}
    trailer_sources, checked_trailers = _commit_trailer_declarations(pr) if pr else ([], False)
    sources = []
    if body_decl["ai"]:
        sources.append("PR body AI-assisted checkbox")
    sources.extend(trailer_sources)
    sources = list(dict.fromkeys(sources))
    checked = [*(["PR body"] if checked_body else []), *(["commit trailers"] if checked_trailers else [])]
    n = len(runs)
    explicit_no_ai = body_decl["no_ai"]
    declared = bool(sources)
    conflict = explicit_no_ai and declared

    if not checked:
        return _finding("declaration", "Declaration", "inconclusive", "low",
                        "no PR body or commit range was given to check declarations",
                        declared=False, explicit_no_ai=False, conflict=False, sources=[], checked=[], linked_runs=n)

    if checked_body and checked_trailers:
        checked_note = "checked PR body and commit trailers"
    elif checked_trailers:
        checked_note = "checked commit trailers only; no PR body given"
    else:
        checked_note = "checked PR body only; no commit range given"

    wrote_note = ""
    if n > 0 and pr and scope and scope.get("status") != "inconclusive":
        total_pr = len(list(dict.fromkeys(_norm_rel(f) for f in pr["files"] if _norm_rel(f))))
        if total_pr > 0 and not (scope.get("status") == "missing" and not scope.get("unwritten")
                                 and not scope.get("different") and not scope.get("unchecked")):
            not_matched = sum(len(scope.get(k) or ()) for k in ("unwritten", "different", "unchecked"))
            matched = max(total_pr - not_matched, 0)
            if matched > 0:
                wrote_note = f" (wrote {matched} of {total_pr} PR files)"

    runs_phrase = f"{n} verified run{'s' * (n != 1)} linked{wrote_note}"
    src_phrase = ", ".join(sources)

    if conflict:
        if body_decl["ai"] and trailer_sources:
            why = f"PR body checks both AI-assisted and no-AI checkboxes ({src_phrase})"
        elif body_decl["ai"]:
            why = "PR body checks both AI-assisted and no-AI checkboxes"
        else:
            why = f"PR body declares no AI assistance, conflicting with {src_phrase}"
        tail = f"; {runs_phrase}" if n > 0 else ", and no verified run is linked to this PR"
        return _finding("declaration", "Declaration", "partial", "medium", why + tail,
                        declared=declared, explicit_no_ai=explicit_no_ai, conflict=True, sources=sources,
                        checked=checked, linked_runs=n)

    if declared and n > 0:
        return _finding("declaration", "Declaration", "present", "high",
                        f"AI assistance declared ({src_phrase}); {runs_phrase}",
                        declared=True, explicit_no_ai=False, conflict=False, sources=sources,
                        checked=checked, linked_runs=n)
    if not declared and n > 0:
        if explicit_no_ai:
            return _finding("declaration", "Declaration", "partial", "high",
                            f"PR body declares no AI assistance, but {runs_phrase}",
                            declared=False, explicit_no_ai=True, conflict=False, sources=[],
                            checked=checked, linked_runs=n)
        return _finding("declaration", "Declaration", "partial", "medium",
                        f"no AI assistance declared ({checked_note}), but {runs_phrase}",
                        declared=False, explicit_no_ai=False, conflict=False, sources=[],
                        checked=checked, linked_runs=n)
    if declared and n == 0:
        return _finding("declaration", "Declaration", "missing", "high",
                        f"AI assistance declared ({src_phrase}), but no verified run is linked to this PR",
                        declared=True, explicit_no_ai=False, conflict=False, sources=sources,
                        checked=checked, linked_runs=0)
    if explicit_no_ai:
        summary = "PR body declares no AI assistance and no verified run is linked (unrecorded agent help cannot be ruled out)"
    else:
        summary = f"no AI assistance declared ({checked_note}) and no verified run is linked (unrecorded agent help cannot be ruled out)"
    return _finding("declaration", "Declaration", "inconclusive", "low", summary,
                    declared=False, explicit_no_ai=explicit_no_ai, conflict=False, sources=[],
                    checked=checked, linked_runs=0)


def _grade_no_runs(pr=None, pr_body=None):
    """Seven findings for an opt-in 0-run card: run-backed findings are inconclusive ("no packet given") and
    Declaration is graded from PR body / commit trailers."""
    return [
        _finding("ask", "Ask", "inconclusive", "low", "no packet given"),
        _finding("scope", "Scope", "inconclusive", "low", "no packet given"),
        _finding("tests", "Tests", "inconclusive", "low", "no packet given"),
        _finding("people", "People", "inconclusive", "low", "no packet given"),
        _finding("record", "Record", "inconclusive", "low", "no packet given"),
        _finding("policy", "Policy", "inconclusive", "low", "no packet given"),
        _declaration_finding([], pr=pr, scope=None, pr_body=pr_body),
    ]


def _grade(runs, bad, pr, link, dropped=(), pr_body=None):
    """The graded findings of the verified `runs` (dicts with `run_id`, `records`, `opened`, `entry`, `review`, `outcomes`,
    `folds`, `commands`). Nothing is graded when any run failed to verify: the one finding says so."""
    if bad:
        why = "; ".join(f"{b['run_id'][:12]}: {b['failure']}" for b in bad)
        return [_finding("record", "Record", "missing", "high", f"FAILED: {_clean(why)}", failed=True)]
    scope, tests = _scope_finding(runs, pr), _tests_finding(runs, pr)
    off = [f for k in ("different", "unchecked", "unwritten") for f in scope.get(k, ())]
    if off and tests["status"] == "present":   # a passing check is no proof about content the PR's head does not hold
        tests = {**tests, "status": "partial", "confidence": "medium", "summary": tests["summary"] + (
            f"; the last passing check ran on content the PR's head doesn't hold ({_code(off[0])}"
            + (f" and {len(off) - 1} more" if len(off) > 1 else "") + ": not what a run last wrote, or not written by one)")}
    return [_ask_finding(runs), scope, tests, _people_finding(runs),
            _record_finding(runs, link, dropped), _policy_finding(runs),
            _declaration_finding(runs, pr=pr, scope=scope, pr_body=pr_body)]


def _level(doc, fail_on):
    """The gate's level: `fail_on` when given; else `default` for a card CI recomputed (it fails only on what the proof
    says is wrong) and `never` for the author's own (`tracekit proof > proof.md && gh pr comment` keeps working: it fails
    only on an unverified run)."""
    return fail_on or ("default" if doc.get("mode") == "reviewer" else "never")


def _fails(f, level):
    """Whether finding `f` fails the gate at `level`. At `default`: a finding that says its record is wrong (`failed`) or
    that evidence was held back or a check failed (`gate`, set by the finding: a check whose last run failed or whose
    outcome is unknown, a command left out of the packet with no shown check after it, or a run still open when it was
    exported). A stricter `--fail-on` adds a status at that level or worse, at medium confidence or higher."""
    if level == "never":
        return False
    return bool(f.get("failed") or f.get("gate")
                or level != "default" and f["status"] in FAIL_ON[level] and CONFIDENCE.index(f["confidence"]) >= 1)


def failing(doc, fail_on=None):
    """Whether `doc` fails the gate: a run that did not verify, or an opening that did not open its commitment (the
    packet was changed), else a finding that `_fails` at the level (`--fail-on`, default `default` for the reviewer's
    card, `never` for the author's)."""
    if any(r["verdict"] != "verified" for r in doc["runs"]) or (doc.get("packet") or {}).get("dropped"):
        return True
    level = _level(doc, fail_on)
    return any(_fails(f, level) for f in doc["findings"])


def junit(doc, fail_on=None):
    """JUnit XML of the findings, one testcase each: a failure where `failing` counts the finding, skipped where it is
    inconclusive or low confidence, else a pass. The text is the finding's summary (for GitLab, Azure Pipelines,
    Bitbucket and Jenkins)."""
    level = _level(doc, fail_on)
    suite = ElementTree.Element("testsuite", name="tracekit proof")
    counts = collections.Counter()
    for f in doc["findings"]:
        case = ElementTree.SubElement(suite, "testcase", classname="tracekit.proof", name=f["title"])
        text = _CONTROL.sub("", f"{f['status']} ({f['confidence']} confidence): {f['summary']}")
        if f.get("failed") or _fails(f, level):
            ElementTree.SubElement(case, "failure", message=text).text = text
            counts["failures"] += 1
        elif f["status"] == "inconclusive":
            ElementTree.SubElement(case, "skipped", message=text)
            counts["skipped"] += 1
        else:
            ElementTree.SubElement(case, "system-out").text = text
    suite.set("tests", str(len(doc["findings"])))
    suite.set("failures", str(counts["failures"]))
    suite.set("skipped", str(counts["skipped"]))
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ElementTree.tostring(suite, encoding="unicode") + "\n"


def _findings_block(doc):
    lines = ["**Findings**"]
    for f in doc["findings"]:
        refs = ""
        if f["seqs"]:   # a record seq is a run's: with several runs each is named beside its run
            many = len(f["seqs"]) > 1
            refs = " (" + "; ".join(
                (f"run {_code(rid[:12])}, " if many else "") + f"records {_refs(ss)}" for rid, ss in f["seqs"].items()) + ")"
        lines.append(f"- **{f['title']}** — {f['status']} · {f['confidence']}: {f['summary']}{refs}")
    return "\n".join(lines)


def _redacted_note(cmds):
    n = cmds["redacted_calls"]
    if n:
        return f"{n} call{'s' * (n != 1)}'{'s' * (n == 1)} arguments redacted"
    return "redacted check result" if any(c["redacted"] for c in cmds["checks"].values()) else None


def _top_checks_phrase(run):
    """Short checks clause for the opening sentence."""
    cmds, vault_st = run["commands"], run["vault"]["status"]
    has_unread = vault_st not in ("ok", "packet") or bool(cmds["unreadable_tools"])
    red_note = _redacted_note(cmds)
    ran =[(name, cmds["checks"][k]["last"]["status"]) for k, name in (("lint", "lint"), ("build", "build"), ("test", "tests"))
           if cmds["checks"][k]["count"] > 0]
    if not ran:
        if has_unread and run["total_calls"] > 0:
            return f"checks unknown ({_no_content_why(vault_st)})"
        return f"checks incomplete ({red_note})" if red_note else "no tests/lint/build ran"
    if all(st == "passed" for _, st in ran):
        phrase = ((" and " if len(ran) <= 2 else ", ").join(n for n, _ in ran)) + " passed"
    else:
        phrase = ", ".join(f"{n} {st}" for n, st in ran)
    return phrase + (f" ({red_note})" if red_note else " (unread calls present)" if has_unread else "")


def _top_said_phrase(said):
    fixed = {"clean": "no claim contradicted the record", "no_messages": "no model messages to check",
             "uncheckable": "could not check claims"}
    if said["status"] in fixed:
        return fixed[said["status"]]
    parts = []
    if said["contradicted"]:
        n = said["contradicted"]
        rules = ", ".join(dict.fromkeys(f["rule"] for f in said["findings"] if f["kind"] == "contradicted"))
        parts.append(f"{n} contradicted claim{'s' * (n != 1)} ({rules})")
    if said["unmentioned"]:
        n = said["unmentioned"]
        parts.append(f"{n} unmentioned action{'s' * (n != 1)}")
    return " and ".join(parts)


def _format_files_line(ws, vault_status):
    if ws["records"] == 0:
        return "None recorded."
    if ws["total"] == 0 and ws["truncated"]:
        return "Scan truncated before finishing; file changes unknown."
    parts = [f"{ws[k]} {k}" for k in ("created", "modified", "deleted") if ws[k]]
    if ws["more"]:
        parts.append(f"+{ws['more']} more not listed")
    summary = ", ".join(parts) or "0 changes"
    if ws["files"]:   # the names that were opened are shown; the rest are said not to be
        listed = ", ".join(_code(f["path"]) for f in ws["files"]) + (f", +{ws['files_omitted']} more" if ws["files_omitted"] else "")
        line = f"{summary} ({listed}" + (f"; {ws['unnamed']} more record{'s' * (ws['unnamed'] != 1)} not opened "
                                          f"— {_no_content_why(vault_status)}" if ws["unnamed"] else "") + ")"
    else:
        line = f"{summary} (names not shown — {_no_content_why(vault_status)})"
    return line + ("; hook scan was truncated" if ws["truncated"] else "")


def _format_check_line(label, info, red_note, has_unread):
    if not info["count"]:
        return (f"- {label}: none seen ({red_note})" if red_note else
                f"- {label}: none seen (unread calls present)" if has_unread else f"- {label}: none ran")
    last, n = info["last"], info["count"]
    st = last["status"]
    badge = f"**{st}**" if st in ("passed", "failed", "blocked") else st
    runs_word = f"{n} run{'s' * (n != 1)}"
    if red_note or has_unread:
        notes = [runs_word, *(["redacted"] if last["redacted"] else []),
                 red_note if red_note else "unread calls present"]
        return f"- {label}: {badge} — {_code(last['command'])} ({'; '.join(notes)})"
    tail = f"{runs_word}; last {st}" if n > 1 and st in ("passed", "failed", "blocked") else runs_word
    return f"- {label}: {badge} — {_code(last['command'])} ({tail})"


def _render_single_run(run, heading=None, reviewer=False, tests=None):
    """Render one run as Markdown lines. `reviewer`: a card CI recomputed from a packet (no said-against-did)."""
    if run["verdict"] != "verified":
        lead = f"### Run {_code(run['run_id'][:12])}\n\n" if heading else ""
        return f"{lead}**Tracekit run proof** — {run['verdict'].upper()} ({_code(run['run_id'][:12])}): {_code(run['failure'])}"

    dec, ws, cmds, said, vault_st = (run[k] for k in ("decisions", "workspace", "commands", "said_vs_did", "vault"))
    vault_st = vault_st["status"]
    call_bits = [f"{dec['allow']} allowed", *([f"{dec['flag']} flagged"] if dec["flag"] else []),
                 f"{dec['deny']} blocked", f"{dec['ask']} held", f"{run['total_gaps']} gap{'s' * (run['total_gaps'] != 1)}"]
    files_bit = ("0 files changed" if ws["records"] == 0 else
                 "file changes unknown (scan truncated)" if ws["total"] == 0 and ws["truncated"] else
                 f"{ws['total']} file{'s' * (ws['total'] != 1)} changed")
    open_note = " (run still open)" if run["state"] != "final" else ""
    lead_note = "" if heading or reviewer else " (an author-side summary, not evidence)"
    said_bit = "" if reviewer else f", {_top_said_phrase(said)}"
    # the headline agrees with the Tests finding, which sees every linked run and the packet's gaps
    # (the author's own phrase says more about checks it could not read, so it yields only to a "partial" Tests)
    checks_bit = (_top_checks_phrase(run) if not tests or tests["status"] == "present"
                  or not reviewer and tests["status"] != "partial" else
                  f"tests {tests['status']} (see Tests below)")

    lines = ([f"### {heading}", ""] if heading else []) + [
        f"**Tracekit run proof**{lead_note} — Verified{' by CI against the pinned trust' * reviewer} "
        f"({_code(run['assurance_label'])}){open_note}: "
        f"{run['total_calls']} tool call{'s' * (run['total_calls'] != 1)} ({', '.join(call_bits)}), "
        f"{files_bit}, {checks_bit}{said_bit}.",
        "",
        "**Asked:** " + (_code(run["prompt"]) if run["prompt_state"] == "shown" else
                         "not shown (redacted — commitment not opened)" if run["prompt_state"] == "redacted" else
                         f"not shown ({_no_content_why(vault_st)})" if run["prompt_state"] == "unavailable" else "none recorded"),
        "",
    ]

    # Commands
    if cmds["total_calls"] == 0:
        lines.append("**Commands:** none")
    elif cmds["unreadable_tools"] and not (cmds["groups"] or cmds["other_tools"] or cmds["redacted_tools"]):
        lines += [f"**Commands ({cmds['total_calls']} tool call{'s' * (cmds['total_calls'] != 1)}; "
                  f"arguments not shown — {_no_content_why(vault_st)}):**",
                  f"- Tools: {_tool_counts(cmds['unreadable_tools'])}"]
    else:
        lines.append(f"**Commands ({cmds['shell_total']} shell; {cmds['total_calls']} tool "
                     f"call{'s' * (cmds['total_calls'] != 1)} total):**")
        for g in cmds["groups"]:
            entries = [
                f"{_code(e['command'])}" + (f" ({', '.join(t)})" if t else "")
                for e in g["commands"]
                for t in ([*(["×" + str(e["count"])] if e["count"] > 1 else []), *(["redacted"] if e.get("redacted") else [])],)
            ]
            if entries:
                body = ", ".join(entries) + (f", +{g['omitted']} more" if g["omitted"] else "")
            else:
                body = "omitted (see below)"
            lines.append(f"- {g['label']} (`{g['count']}`): {body}")
        for key, label, note in (
            ("other_tools", "Other tools", ""),
            ("redacted_tools", "Redacted arguments", ", commitment not opened"),
            ("unreadable_tools", "Unread arguments", f", {_no_content_why(vault_st)}"),
        ):
            if cmds[key]:
                lines.append(f"- {label} (`{sum(cmds[key].values())}`{note}): {_tool_counts(cmds[key])}")
    lines += ["", f"**Files changed (hook-reported, `workspace.effect`):** {_format_files_line(ws, vault_st)}", ""]

    # Checks
    red_note, has_unread = _redacted_note(cmds), bool(cmds["unreadable_tools"])
    if has_unread and not cmds["groups"] and not any(c["count"] for c in cmds["checks"].values()):
        lines.append(f"**Checks:** Not available ({_no_content_why(vault_st)}; command arguments are committed as salted hashes).")
    else:
        lines.append("**Checks:**" if red_note or has_unread else "**Checks (last run of each):**")
        lines += [_format_check_line(lbl, cmds["checks"][k], red_note, has_unread)
                  for k, lbl in (("test", "Tests"), ("lint", "Lint"), ("build", "Build"))]
    lines.append("")

    # Policy & gaps (only shown when non-empty so clean runs stay short)
    attention = []
    if dec["deny"]:
        ran_anyway = run["permissions"].get("blocked · ran anyway")
        attention.append(f"- Blocked: `{dec['deny']}`" + (f" ({ran_anyway} ran anyway)" if ran_anyway else ""))
    if dec["ask"]:
        hold_str = ", ".join(
            f"{n} {k if (k.removesuffix(' · ran anyway') in _KNOWN_HOLD_OUTCOMES or k.startswith('allowed by you in ')) else _code(k)}"
            for k, n in run["holds"].items())
        attention.append(f"- Held: `{dec['ask']}`" + (f" ({hold_str})" if hold_str else ""))
    if dec["flag"]:
        attention.append(f"- Flagged: `{dec['flag']}`")
    if run["total_gaps"]:
        gap_str = ", ".join(
            f"{_code(k)} ({n}: {view.GAP_WORDS[k]})" if k in view.GAP_WORDS else f"{_code(k)} ({n})"
            for k, n in run["gaps"].items())
        attention.append(f"- Gaps: `{run['total_gaps']}` — {gap_str}")
    if vault_st == "alert":
        attention.append(f"- Vault alert: {_code(run['vault']['detail'])} (vault content omitted)")
    if attention:
        lines += ["**Policy & gaps:**", *attention, ""]

    # Said against did (rule title stays prose; every finding detail goes through _code())
    if reviewer:
        pass
    elif said["status"] == "clean":
        lines.append("**Said against did:** No claim contradicted the record.")
    elif said["status"] == "no_messages":
        lines.append("**Said against did:** No model messages recorded to check.")
    elif said["status"] == "uncheckable":
        lines.append(f"**Said against did:** Could not check claims ({_clean(said['reason'])}).")
    else:
        lines.append("**Said against did:**")
        for f in said["findings"][:MAX_FINDINGS]:
            tag = f"{f['rule']}, redacted" if f["redacted"] else f["rule"]
            lines.append(f"- {f['title']} ({tag})" + (f": {_code(f['detail'])}" if f.get("detail") else ""))
        if len(said["findings"]) > MAX_FINDINGS:
            more = len(said["findings"]) - MAX_FINDINGS
            analyze_cmd = _code("tracekit analyze --v2 --run " + run["run_id"])
            lines.append(f"- +{more} more finding{'s' * (more != 1)} (run {analyze_cmd})")

    mc = run.get("matched_commits") or ()
    unmatched = run.get("unmatched_commits") or ()
    target_n = run.get("target_commit_count") or len(mc)
    commit_note = ""
    if mc:
        lbl = "commit" if len(mc) == 1 else "commits"
        shown_c = ", ".join(f"<code>{html.escape(_clean(c[:7]), quote=False)}</code>" for c in mc[:3])
        if len(mc) > 3:
            shown_c += f", +{len(mc) - 3} more"
        cov = f"{len(mc)} of {target_n} PR commits; " if unmatched else ""
        commit_note = (f" · {lbl} {shown_c} ({cov}named in this run's own "
                       "<code>git commit</code> output; not checked against the repository)")

    lines += [
        "",
        "<details>",
        f"<summary>Verify this run (<code>{html.escape(_clean(run['short_id']), quote=False)}</code> · "
        f"{run['records']} signed records{commit_note})</summary>",
        "",
        *(["CI verified this run's signed records against the base branch's `trust.json`, and recomputed this card "
           "from them and from the packet's openings that opened their signed commitments. Nothing the author wrote "
           "in the packet was trusted." + (" The signer runs as the author's own user, so the records show that "
                                           "nothing changed after signing, not that the author could not have "
                                           "written them." if run["same_user"] else ""), ""] if reviewer else [
            "This comment is an author-side summary, not evidence.",
            "",
            "**Reviewer — verify the attached bundle against the base branch's `trust.json`:**",
            "",
            *_code_block(run["verify_commands"]["reviewer"]),
            "",
            "**Author — export this run's bundle and (once, for the base branch) its trust file:**",
            *([f"(Bundle written to {_code(run['bundle'])}.)"] if run["bundle"] else []),
            "",
            *_code_block(run["verify_commands"]["author"]),
            "",
        ]),
        f"- Agent: {_code(run['agent'])} ({_code(run['state'])})",
        f"- Integrity: {_code(run['integrity'])} · Assurance: {_code(run['assurance_label'])}",
        f"- Run ID: {_code(run['run_id'])}",
        "- Captured from " + (", ".join(_code(s[:MAX_SOURCE]) for s in run["sources"]) or "tool calls only")
        + "; it cannot see what happened outside the agent's hooks and the observed workspace",
        *([f"- Matched PR commit{'s' * (len(mc) != 1)}: {', '.join(_code(c) for c in mc)} ({_MATCH_SOURCE})"] if mc else []),
        *([f"- Matched {len(mc)} of {target_n} PR commits; not matched by any scanned run: "
           f"{', '.join(_code(c) for c in unmatched)}"] if unmatched else []),
        *([f"- Newer records not yet covered by a checkpoint: `{run['uncovered']}`"] if run["uncovered"] else []),
        "</details>",
    ]
    return "\n".join(lines)


def _omitted_note(count, kind):
    return f"+{count} more {kind}{'s' * (count != 1)} not shown (GitHub's {MAX_COMMENT_CHARS:,}-character limit)"


def _render_doc(doc, all_runs=None, dropped_runs=0):
    """The card: its first paragraph, then the graded findings, then each run's detail."""
    head, _, rest = _render_runs(doc, all_runs, dropped_runs).partition("\n\n")
    n = len((doc.get("packet") or {}).get("dropped") or ())
    if n and all(r["verdict"] == "verified" for r in doc["runs"]):
        head = head.replace(MARKER + "\n", f"{MARKER}\n**Tracekit run proof** — FAILED: {n} opening{'s' * (n != 1)} in the "
                            "packet did not open the signed commitment of its record (listed below); the packet was "
                            f"changed.\n\n", 1)
    if dropped_runs:
        note, _, rest = rest.partition("\n\n")
        head += "\n\n" + note
    if any(r["verdict"] != "verified" for r in doc["runs"]) or not doc.get("findings"):
        return "\n\n".join(x for x in (head, rest, _packet_block(doc)) if x)   # a FAILED card says what in the packet did it
    return "\n\n".join(x for x in (head, _findings_block(doc), _packet_block(doc), rest) if x)


def _packet_block(doc):
    """What CI found wrong with the author's packet: openings dropped, and claims `proof.json` made beyond the records."""
    p, lines = doc.get("packet") or {}, []
    if p.get("dropped"):
        lines += [f"**{len(p['dropped'])} opening{'s' * (len(p['dropped']) != 1)} dropped** (nothing was graded from "
                  f"{'it' if len(p['dropped']) == 1 else 'them'}):",
                  *(f"- run {_code(d['run_id'][:12])}, record {d['run_seq']}: {_clean(d['why'])}" for d in p["dropped"][:MAX_FINDINGS]),
                  *([f"- +{len(p['dropped']) - MAX_FINDINGS} more"] if len(p["dropped"]) > MAX_FINDINGS else [])]
    if p.get("foreign"):
        lines += [f"**{len(p['foreign'])} run{'s' * (len(p['foreign']) != 1)} in the packet {'is' if len(p['foreign']) == 1 else 'are'} "
                  "not this PR's work** (none of its looks saw the PR's base or a commit of its range; graded out, and its "
                  "commands are not shown):",
                  *(f"- run {_code(rid[:12])}" for rid in p["foreign"][:MAX_FINDINGS])]
    if p.get("claimed_more"):
        lines += ["**The author's `proof.json` and CI's card differ** (CI's is graded from the verified records; "
                  "the author's says more):",
                  *(f"- {_clean(c)}" for c in p["claimed_more"])]
    if p.get("notes"):
        lines += ["**Packet notes:**", *(f"- {_clean(n)}" for n in p["notes"])]
    return "\n".join(lines)


def _render_runs(doc, all_runs, dropped_runs):
    runs, reviewer = doc["runs"], doc.get("mode") == "reviewer"
    tests = next((f for f in doc.get("findings") or () if f["id"] == "tests"), None)
    if not runs:
        return MARKER + "\n**Tracekit run proof** — No runs linked (no packet given): checked declarations only."
    if len(runs) == 1 and not dropped_runs:
        return MARKER + "\n" + _render_single_run(runs[0], reviewer=reviewer, tests=tests)
    header_runs = all_runs if all_runs is not None else runs
    bad = [r for r in header_runs if r["verdict"] != "verified"]
    if bad:
        return "\n".join([
            MARKER, f"**Tracekit run proof ({len(header_runs)} runs)** — {len(bad)} of {len(header_runs)} runs did not verify:",
            *(f"- {r['verdict'].upper()} ({_code(r['run_id'][:12])}): {_code(r['failure'])}" for r in bad),
        ])
    total_calls = sum(r["total_calls"] for r in header_runs)
    total_files = sum(r["workspace"]["total"] for r in header_runs)
    who = "verified by CI against the pinned trust" if reviewer else "an author-side summary, not evidence"
    lines = [MARKER, f"**Tracekit run proof ({len(header_runs)} runs)** ({who}) — "
             f"All {len(header_runs)} runs verified ({total_calls} tool calls, {total_files} file changes across runs).", ""]
    if dropped_runs:
        lines += [_omitted_note(dropped_runs, "run"), ""]
    for i, r in enumerate(runs):
        if i:
            lines += ["", "---", ""]
        lines.append(_render_single_run(r, heading=f"Run {_code(r['short_id'])} ({_code(r['agent'])})",
                                        reviewer=reviewer, tests=tests))
    return "\n".join(lines)


def _append_outside_block(md, doc):
    """Append unsigned outside git records strictly within the remaining space under `MAX_COMMENT_CHARS`."""
    if any(r["verdict"] != "verified" for r in doc["runs"]) or not doc.get("findings"):
        return md
    remaining = MAX_COMMENT_CHARS - len(md) - 2
    if remaining <= 0:
        return md
    outside = outside_git.markdown_block(
        doc.get("outside_evidence") or (),
        max_chars=remaining,
        omitted_commits=int(doc.get("outside_evidence_omitted_commits") or 0),
    )
    return f"{md}\n\n{outside}" if outside else md


def markdown(doc):
    """Render the build() dict as GitHub-flavoured Markdown within GitHub's 65,536-character comment limit."""
    md = _render_doc(doc)
    if len(md) <= MAX_COMMENT_CHARS:
        return _append_outside_block(md, doc)

    # Fit within MAX_COMMENT_CHARS by dropping whole runs/commands rather than cutting risky lines.
    all_runs = doc["runs"]
    trimmed_runs = [
        r if r["verdict"] != "verified" else {
            **r,
            "commands": {
                **r["commands"],
                "groups": [{**g, "commands": [], "omitted": g["omitted"] + len(g["commands"])}
                           for g in r["commands"]["groups"]],
            },
        }
        for r in all_runs
    ]

    def _state(n_kept):
        kept = trimmed_runs[:n_kept]
        om = sum(g["omitted"] for r in kept if r["verdict"] == "verified" for g in r["commands"]["groups"])
        cap = sum(len(g["commands"]) for r in all_runs[:n_kept] if r["verdict"] == "verified"
                  for g in r["commands"]["groups"])
        return kept, om, cap

    def _render_capped(kept, dropped_runs, om, cap):
        body = _render_doc({**doc, "runs": kept}, all_runs=all_runs, dropped_runs=dropped_runs)
        return body + (f"\n\n{_omitted_note(om, 'command')}" if cap else "")

    n_kept = len(trimmed_runs)
    kept, omitted, cap_dropped = _state(n_kept)
    cur = _render_capped(kept, 0, omitted, cap_dropped)
    while n_kept > 1 and len(cur) > MAX_COMMENT_CHARS:
        n_kept -= 1
        kept, omitted, cap_dropped = _state(n_kept)
        cur = _render_capped(kept, len(all_runs) - n_kept, omitted, cap_dropped)
    dropped_runs = len(all_runs) - n_kept

    items = [
        (_GROUP_RANK.get(orig_g["key"], len(_GROUP_ORDER)), r_idx, e_idx, new_g, entry)
        for r_idx, (orig_r, new_r) in enumerate(zip(all_runs[:n_kept], kept))
        if orig_r["verdict"] == "verified"
        for orig_g, new_g in zip(orig_r["commands"]["groups"], new_r["commands"]["groups"])
        for e_idx, entry in enumerate(orig_g["commands"])
    ]
    items.sort(key=lambda x: (x[0], x[1], x[2]))
    for _, _, _, g, entry in items:
        slack = (19 if not g["commands"] else 0) + (80 if cap_dropped == 1 else 2)
        if len(cur) + len(entry["command"]) - slack > MAX_COMMENT_CHARS:
            continue
        g["commands"].append(entry)
        g["omitted"] -= 1
        cand = _render_capped(kept, dropped_runs, omitted - 1, cap_dropped - 1)
        if len(cand) <= MAX_COMMENT_CHARS:
            omitted -= 1
            cap_dropped -= 1
            cur = cand
        else:
            g["commands"].pop()
            g["omitted"] += 1
    return _append_outside_block(cur, doc)


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="tracekit proof",
        allow_abbrev=False,
        description="Verify one or more v2 runs and print a short Markdown summary for a pull request "
                    "(an author-side summary, not evidence). Review the printed Markdown before posting with `gh pr comment`.",
    )
    ap.add_argument("run_ids", nargs="*", metavar="RUN_ID",
                    help="run id(s) to summarise (default: the dev signer's last finished run)")
    ap.add_argument("--run", dest="runs", action="append", default=[], metavar="RUN_ID",
                    help="run id to summarise (repeatable for multi-run PRs)")
    ap.add_argument("--commits", action="append", default=[], metavar="SPEC",
                    help="the PR's commit SHA(s) (comma-separated or repeatable) or a local two-dot git range like origin/main..HEAD: links the runs whose signed workspace looks saw the PR's base or one of its commits and that wrote a PR file (others at those commits are listed on stderr, `--run` includes one); fails closed when none is placed")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="the same-user dev signer's store (the default)")
    g.add_argument("--config", help="signer.yaml: read its store (reads no content vault)")
    g.add_argument("--data-dir", help="a signer data dir (holds store/ and log.vkey; reads no content vault)")
    ap.add_argument("--log-vkey", help="pin this log vkey (`tracekit signer vkey`) instead of the store's")
    ap.add_argument("--tenant", help="this tenant's runs only")
    ap.add_argument("--open", action="store_true", help="allow runs that are still open (for default selection or --commits matching)")
    ap.add_argument("--out", metavar="FILE", help="also export the verified .tkb bundle to FILE (single run only)")
    ap.add_argument("--json", action="store_true", help="print the summary as one JSON object")
    ap.add_argument("--fail-on", choices=[k for k in FAIL_ON if k != "default"], default=None, metavar="LEVEL",
                    help="also exit 1 when a finding of this status or worse has medium confidence or higher: missing, "
                         "partial, inconclusive; never: no finding fails it. Default: with --packet (the reviewer's CI) "
                         "only what the proof says is wrong fails it (a run that fails to verify, a packet that was "
                         "changed, a check that failed or whose outcome is unknown, a command left out with no shown "
                         "check after it, a run still open when exported); otherwise (the author's card) only an unverified run. "
                         "Exit 2: usage or read error")
    ap.add_argument("--junit", metavar="FILE", help="also write the findings as JUnit XML, one testcase each")
    ap.add_argument("--packet-out", metavar="DIR", help="author side: also write the packet a reviewer's CI checks "
                    f"({PACKET_RUNS}, {PACKET_OPENINGS}, {PACKET_CARD}) to DIR")
    ap.add_argument("--note-out", action="store_true", help="author side: also attach the packet as a git note on the "
                    f"head commit of --commits (under --notes-ref, default {DEFAULT_NOTES_REF}); refuses to overwrite "
                    "an existing note")
    ap.add_argument("--open-prompts", action="store_true", help="with --packet-out or --note-out: open the person's "
                    "prompts too (by default only shell commands, workspace paths and the paths of PR files written "
                    "are opened)")
    ap.add_argument("--packet", metavar="DIR", help="reviewer side: verify the packet in DIR offline against --trust "
                    "and print the card CI recomputed (takes --commits BASE..HEAD, --pr-body-file, --fail-on, --json, --junit)")
    ap.add_argument("--note", action="store_true", help="reviewer side: read the packet from the git note on the head "
                    f"commit of --commits (under --notes-ref, default {DEFAULT_NOTES_REF}), verify it offline against "
                    "--trust, and print the card CI recomputed (takes --commits BASE..HEAD, --pr-body-file, --fail-on, --json, --junit)")
    ap.add_argument("--no-runs", action="store_true", help="reviewer side (opt-in): build a 0-run card without a "
                    "packet or note (marks the six run-backed findings inconclusive and grades Declaration from "
                    "--commits and/or --pr-body-file)")
    ap.add_argument("--pr-body-file", metavar="FILE", help="optional file holding the pull request body (offline; "
                    "parsed only for documented AI-assistance checkboxes in the Declaration finding, never echoed)")
    ap.add_argument("--notes-ref", default=None, metavar="REF", help="with --note-out or --note: git notes ref under "
                    f"refs/notes/ (default: {_short_notes_ref(DEFAULT_NOTES_REF)}, i.e. {DEFAULT_NOTES_REF})")
    ap.add_argument("--trust", metavar="FILE", help="with --packet or --note: the trust.json the base branch pins "
                    "(`tracekit signer trust -o trust.json`)")
    a = ap.parse_args(argv)
    if sum(bool(x) for x in (a.packet, a.note, a.no_runs)) > 1:
        ap.error("pass at most one of --packet, --note, or --no-runs")
    if a.packet_out and a.note_out:
        ap.error("pass --packet-out or --note-out, not both")
    packet_or_note = bool(a.packet or a.note)
    reviewer_mode = bool(packet_or_note or a.no_runs)
    if packet_or_note and not a.trust:
        ap.error(f"{'--note' if a.note else '--packet'} needs --trust trust.json")
    if a.trust and not packet_or_note:
        ap.error("--trust goes with --packet or --note")
    if a.note and not a.commits:
        ap.error("--note needs --commits BASE..HEAD (or a commit SHA)")
    if a.note_out and not a.commits:
        ap.error("--note-out needs --commits BASE..HEAD (or a commit SHA)")
    if a.open_prompts and not (a.packet_out or a.note_out):
        ap.error("--open-prompts goes with --packet-out or --note-out")
    if a.notes_ref is not None and not (a.note or a.note_out):
        ap.error("--notes-ref goes with --note or --note-out")
    if reviewer_mode and (a.runs or a.run_ids or a.packet_out or a.note_out or a.out or a.config or a.data_dir
                          or a.tenant or a.log_vkey or a.open or a.open_prompts):
        flag = "--note" if a.note else "--no-runs" if a.no_runs else "--packet"
        if a.no_runs:
            ap.error(f"{flag} takes --commits, --pr-body-file, --fail-on, --json and --junit only")
        extra = ", --notes-ref" if a.note else ""
        ap.error(f"{flag} reads the packet only: it takes --commits, --trust{extra}, --pr-body-file, --fail-on, --json and --junit")

    dev = not (a.config or a.data_dir)
    if dev and not reviewer_mode and os.environ.get("TRACEKIT_SIGNER"):
        print(f"tracekit proof: TRACEKIT_SIGNER names {os.environ['TRACEKIT_SIGNER']}, but proof reads the dev "
              "signer's store: for a configured signer pass --config signer.yaml", file=sys.stderr)
    try:
        pr_body = _read_pr_body_file(a.pr_body_file) if a.pr_body_file is not None else None
        if a.packet:
            doc = build_from_packet(a.packet, a.trust, commits=a.commits, pr_body=pr_body)
        elif a.note:
            doc = build_from_note(a.trust, commits=a.commits, notes_ref=a.notes_ref, pr_body=pr_body)
        elif a.no_runs:
            doc = build_no_runs(commits=a.commits, pr_body=pr_body)
        else:
            doc = build(signer_config(a.config, a.data_dir), run_ids=[*a.runs, *a.run_ids], tenant=a.tenant,
                        log_vkey=a.log_vkey, include_open=a.open, out_bundle=a.out,
                        connect=report.running if dev else None, config=a.config, data_dir=a.data_dir,
                        say=lambda s: print(f"tracekit proof: {s}", file=sys.stderr),
                        commits=a.commits, packet_out=a.packet_out, open_prompts=a.open_prompts,
                        note_out=a.note_out, notes_ref=a.notes_ref, pr_body=pr_body)
    except (OSError, ValueError, StorageCorrupt, StorageUnavailable) as e:
        print(f"tracekit proof: {e}", file=sys.stderr)
        return 1 if isinstance(e, Unverified) else 2
    if a.junit:
        try:
            with open(a.junit, "w", encoding="utf-8") as f:
                f.write(junit(doc, a.fail_on))
        except OSError as e:
            print(f"tracekit proof: {e}", file=sys.stderr)
            return 2
    print(json.dumps(doc, indent=2) if a.json else markdown(doc))
    return int(failing(doc, a.fail_on))


if __name__ == "__main__":
    sys.exit(main())
