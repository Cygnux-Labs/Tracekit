"""Policy v2 compiler: YAML or JSON in, canonical JSON and a policy_hash out.

Patterns are limited to a syntax that RE2 and the `regex` module (ASCII mode, after `translate`) match the same way,
so a decision does not depend on which engine made it. `build` returns every lint error at once.
"""
import functools
import hashlib
import collections
import itertools
import json
import ntpath
import os
import posixpath
import re

from .. import privacy, yamlmini
from ..policy import PolicyError, _sre_c, check_regex, parsed
from ..wiki import wiki_url

SECTIONS = ("deny", "ask", "flag")
DETECT = ("sequences", "limits", "respond")   # signer-side detection (signer/detect.py), merged by id like rules
TOP_KEYS = {"version", "description", "extends", "tools", "untrusted", "handoffs", "structured_output", "unknown_tools",
            "explains", "on_parse_error", "oversize", "label_inherit_s", "approval_agent", *SECTIONS, *DETECT}
RULE_KEYS = {"id", "class", "tool", "field", "pattern", "unless", "unless_cli", "reason", "rationale", "label", "approval",
             "from", "remedy", "when", "mode"}
CLI_KEYS = {"command", "flag", "without", "alone", "required"}   # an unless_cli entry's (_lint_cli)
_FLAG = re.compile(r"--?[A-Za-z0-9][\w.-]*")
# the labels a run can carry (docs/policy-v2.md#run-conditions): a closed set. The signer sets one when a call that
# runs matches a rule whose `label` it is (secrets_access: a read of a secret, dev.yaml's TK-F033), and
# untrusted_content also when a tool the policy's `untrusted` list names runs or an input is observed as untrusted; a
# person may clear one
RUN_LABELS = ("secrets_access", "untrusted_content")
# a rule's field: the labels of the rules the call matched, sorted and joined by a space (labels_subject)
LABELS_FIELD = "labels"
MAX_REMEDY = 200   # characters: one sentence the agent and the person read with the decision
# the rule ids the engine and the signer give a decision themselves (and TK-APPROVAL-*): a rule can't pass for one
RESERVED_IDS = {"TK-UNKNOWN-TOOL", "TK-SQL-PARSE", "TK-SHELL-PARSE", "TK-PS-UNREAD", "TK-SOURCE-PARSE", "TK-OVERSIZE",
                "TK-ENGINE-ERROR", "TK-ARGS-INVALID", "TK-CONSTRAINT", "TK-HOLD", "TK-QUARANTINE", "TK-LIMIT-SUM",
                "TK-APPROVED", "TK-A2A-NAME", "TK-GRANT",
                "TK-HOOK-BLOCKED",   # tracekit audit's id for a call an agent's hook denies before the policy
                privacy.HIDDEN_CODE}
# a plain reason for each reserved id the engine or signer gives itself that ENGINE_REASONS has none for: what a notice
# or a viewer tells a person when its rule id names one (a test keeps every reserved id worded)
RESERVED_REASONS = {
    "TK-UNKNOWN-TOOL": "a tool the policy does not map", "TK-OVERSIZE": "arguments too large to check",
    "TK-PS-UNREAD": "a PowerShell command the reader cannot safely understand; the pack's unknown-tool decision applies",
    "TK-ENGINE-ERROR": "the policy engine failed on these arguments, so the call was denied",
    "TK-ARGS-INVALID": "arguments the signer could not read, so it refused the call",
    "TK-LIMIT-SUM": "a sum limit counts this call and its amount could not be read",
    "TK-CONSTRAINT": "your request in this run said not to do this, so a person must approve it",
    "TK-HOLD": "the run is held by an incident: every call waits for a person",
    "TK-QUARANTINE": "the run is quarantined by an incident: its calls are refused",
    "TK-APPROVED": "a person approved this call", "TK-GRANT": "a payment grant a person gave covers this call",
    "TK-HOOK-BLOCKED": "the agent's Tracekit hook denied this call before the policy decided it"}


def reserved_reason(rule_id):
    """The plain reason of a reserved rule id, or None for any other id."""
    return (ENGINE_REASONS.get(rule_id) or {}).get("reason") or RESERVED_REASONS.get(rule_id)


# the reason and remedy the signer gives with an id the engine gives itself, as with a rule's own: fixed text, never
# the call's
ENGINE_REASONS = {"TK-A2A-NAME": {
    "reason": "an agent-to-agent name (sender, receiver, projector, modality, weights, a skill or a part kind) is not "
              "printable ASCII without spaces, so a rule written for that name could miss it",
    "remedy": "Spell each name in printable ASCII without spaces: no look-alike, fullwidth, zero-width or control "
              "characters."},
    # #519: a hold for these said no why, and an agent didn't know a readable command was its way through. Short: a
    # harness that cuts the message at 500 characters keeps the remedy and other rules' reasons; and no "a person
    # approves it", which a deny (the strict pack's on_parse_error) can't be
    # #589: the decision's `unread` (engine._unread_cause) picks the cause's own reason and remedy: a function or `bash
    # --version` was told to name its program, which didn't apply
    "TK-SHELL-PARSE": {"reason": "the policy can't read what this shell command runs",
                       "remedy": "Name the program itself (`git push …`, not `$g push …`) so the policy can read it.",
                       "causes": {
                           # short: a harness that shows 500 characters keeps the remedy too
                           "name": {"reason": "its program is a variable the line doesn't set to plain text",
                                    "remedy": "Name the program, or set the variable to plain text earlier on the "
                                              "line."},
                           "pattern": {"reason": "its program's name is a pattern or a brace expansion",
                                       "remedy": "Name the program in full."},
                           "input": {"reason": "a shell or interpreter runs code from a pipe, a file or its input",
                                     "remedy": "Write out the commands it would run."},
                           "code": {"reason": "an interpreter's program runs a command or code it makes at run time "
                                              "(a variable, a here-doc, a computed string)",
                                    "remedy": "Write the command into the program as plain text, or run it directly."},
                           "function": {"reason": "it defines a shell function it doesn't call, or exports one",
                                        "remedy": "Call the function on the same line, or run its commands directly."},
                           "download": {"reason": "it defines a shell function on a line that may download",
                                        "remedy": "Write out the commands the function runs, each program named "
                                                  "plainly."},
                           "typed": {"reason": "it is text typed into a command already running, a key, or a line "
                                               "left open, which runs with what came before or comes after it",
                                     "remedy": "Send the whole command in one call, on lines it closes."},
                           "workdir": {"reason": "its arguments name more than one working directory, or one that "
                                                 "isn't text",
                                       "remedy": "Name one working directory, as text."},
                           "foreign": {"reason": "a shell the policy doesn't read (fish, nu, xonsh …) runs text",
                                       "remedy": "Run the commands with bash or sh."},
                           "readings": {"reason": "a command's expansions combine in more ways than the policy reads",
                                        "remedy": "Write the word plainly, or give its variables their values earlier on "
                                                  "the line."},
                           "assigns": {"reason": "an expansion or arithmetic on the line sets a variable, or a nameref or "
                                                 "${!X@} names one, so the policy can't follow its value",
                                       "remedy": "Give the variable its value with a plain assignment (`F=value;`) before "
                                                 "the commands that use it."},
                           "split": {"reason": "an unquoted expansion may split its word where the policy can't follow (at "
                                               "an IFS the line sets, or a blank given later in a loop)",
                                     "remedy": "Quote the expansion (\"$X\"), or write the words plainly."},
                           "quote": {"reason": "a quote on the line is never closed",
                                     "remedy": "Close the quote."},
                           "body": {"reason": "it updates a git ref through GitHub's API with a body the policy can't "
                                              "read (a file, input or variable), which may force it",
                                    "remedy": "Give the update's fields on the line (-f sha=…), without force."},
                           "output": {"reason": "a download writes a file the policy can't name (a variable, a pattern, a "
                                                "config file, a URL list, a name the server picks, a recursive fetch, an "
                                                "option the policy doesn't know)",
                                      "remedy": "Name the file it writes plainly (-o file), with options the policy "
                                                "knows."},
                           "budget": {"reason": "the line is too long or too complex for the policy to read all of it",
                                      "remedy": "Split it into shorter calls, or write repeated commands as a loop."},
                           "syntax": {"reason": "the line uses shell syntax the policy doesn't read",
                                      "remedy": "Split it into plain commands; pipes, &&, if, for, case and functions "
                                                "are read."}}},
    "TK-SQL-PARSE": {"reason": "the policy can't read this SQL",
                     "remedy": "Close the quote or comment so the policy can read it."},
    # #1194: unread PowerShell gets the pack's unknown-tool floor, and its fixed cause tells the user what was unread
    "TK-PS-UNREAD": {"reason": "the policy can't read what this PowerShell command runs",
                     "remedy": "Name the command and its arguments plainly (`Get-Content file`), or run it in bash.",
                     "causes": {
                         "syntax": {"reason": "its PowerShell syntax isn't one the reader knows",
                                    "remedy": "Write the command and its arguments plainly."},
                         "script_block": {"reason": "a { } script block runs code the reader doesn't follow",
                                          "remedy": "Run each command on the line, named plainly."},
                         "invoke_expression": {"reason": "iex or Invoke-Expression runs text it builds",
                                               "remedy": "Run the command itself, named plainly."},
                         "computed_call": {"reason": "it runs a program or a pipeline input it computes",
                                           "remedy": "Name the program and its arguments plainly."},
                         "subexpression": {"reason": "a $( ) or another expression it doesn't evaluate",
                                           "remedy": "Write the value out, or run the command plainly."},
                         "variable_command": {"reason": "its program is a variable",
                                              "remedy": "Name the program itself."},
                         "encoded_command": {"reason": "it passes code encoded (-EncodedCommand)",
                                             "remedy": "Write the commands out plainly."},
                         "unknown_cmdlet": {"reason": "a command the reader doesn't know",
                                            "remedy": "Use one the reader knows, or run it in bash."},
                         "unknown_parameter": {"reason": "a parameter the reader doesn't know",
                                               "remedy": "Use the parameters the reader knows, or run it in bash."},
                         "ambiguous_parameter": {"reason": "a parameter prefix names more than one parameter",
                                                 "remedy": "Spell the parameter out."},
                         "command_path": {"reason": "its program is named by a path",
                                          "remedy": "Name the program itself."},
                         "unresolved_path": {"reason": "a path holds a variable the reader doesn't know",
                                             "remedy": "Write the path plainly, or use $HOME or $env:USERPROFILE."},
                         "splatting": {"reason": "it passes arguments in a variable or a splat",
                                       "remedy": "Write the arguments out."},
                         "here_string": {"reason": "a here-string holds text the reader doesn't follow",
                                         "remedy": "Write the text as a plain string."},
                         "stop_parsing": {"reason": "it stops parsing the rest of the line (--%)",
                                          "remedy": "Write the command and its arguments plainly."},
                         "foreign_shell": {"reason": "it starts another shell the reader doesn't follow",
                                           "remedy": "Run the commands with bash or sh."}}},
    "TK-SOURCE-PARSE": {"reason": "the policy can't read what this Python cell or delivery runs",
                        "remedy": "Name each browser helper or shell command as a plain call with literal text."},
    # a held call whose approver's copy would hide more than a clean value (privacy.approver_copy): denied, as no
    # person can see what they would approve; the only reason given, so the agent acts on this one
    privacy.HIDDEN_CODE: {"reason": privacy.HIDDEN_CODE_REASON, "remedy": privacy.HIDDEN_CODE_REMEDY}}
# a remedy says what to do, in the present tense: not what one might, could or should do
_HEDGE = re.compile(r"(?i)\b(please|should|would|could|might|maybe|perhaps|consider|try to)\b")
# an ask rule's `approval`: executor t2 runs only the signer's copy; passkey required: approving needs a passkey;
# agent: a reviewer agent may answer calls within its bounds (_lint_agent); grant: a person's intent grant of that intent
# may release the rule's calls within its limits (docs/intent-grants.md; the intents are tracekit.grants.INTENTS)
APPROVAL = {"executor": ("t1", "t2"), "passkey": ("required",), "grant": ("payment.send",)}
SCOPES = ("run", "session", "owner", "principal")
MAX_WINDOW = 86400   # seconds
MAX_STEPS = 64       # an incident cites at most 64 records: one per step
MAX_DETECT = 1024    # sequences and limits together: a decision's `detect` lists at most 1024
MAX_DENIED = 1000    # denied_calls `max`: the calls a scope remembers in its window
TRIGGERS = ("executed_against_policy", "denied_calls", "provenance", "class_mismatch", "refusal_burst", "tamper",
            "unexplained_effect")
NOTIFY_ONLY = ("class_mismatch", "refusal_burst", "tamper")   # never enforced, whatever `respond` says
MODES, ACTIONS = ("off", "shadow", "enforce"), ("notify", "hold", "quarantine")
SEQ_KEYS = {"id", "steps", "scope", "window", "unless"}
LIMIT_KEYS = {"id", "match", "count", "sum", "max", "window", "scope"}
RESPOND_KEYS = {"trigger", "mode", "action", "cooldown_s", "suspend"}   # `suspend` only to refuse it by name
RESPOND_MORE = {"denied_calls": {"max", "window", "scope"}, "refusal_burst": {"max"}}   # the triggers that read more
AGENT_KEYS, BOUND_KEYS, BUDGET_KEYS = {"mode", "allow", "budget", "veto_s"}, {"type", "min", "max", "enum", "pattern"}, \
    {"count", "sum", "window", "scope"}
BOUND_TYPES = {"integer": int, "string": str, "boolean": bool}
# the AI approver (docs/approvals.md#the-ai-approver): the rules an operator's `approval_agent` may list, reviewed like
# any policy change. An allowlist: each has its precedent target in engine.Engine.target, and people answer every other
APPROVER_RULES = ("TK-SHELL-PARSE", "TK-A062", "TK-A025")
APPROVER_KEYS, APPROVER_LABELS = {"mode", "rules", "run", "veto_s"}, ("untrusted_content", "secrets_access")
# rules Tracekit fixes as never an AI approver's, by what they guard (lint names it)
NEVER_APPROVER = {**dict.fromkeys(("TK-A020", "TK-A021", "TK-A035", "TK-A036", "TK-A037", "TK-A038", "TK-A052",
                                   "TK-A053"), "a credential or secret read"),
                  **dict.fromkeys(("TK-A033", "TK-A056"), "a push or merge to main or master")}
MAX_WINDOW_S = 30 * 86400   # a budget's longest window: the signer keeps agent approvals this long
# every class also has `target`: what the call acts on (engine.Engine._targets), so one rule without a class can match it
CLASSES = {"shell": {"command", "argv", "line", "code", "effects", "package_index", "container_host_access",
                     "tracekit", "push", "publish", "requests", "harness_launch", "environment", "gh_runs"},
           "fs": {"path", "op", "content_digest", "ci_workflow", "agent_skill", "git_config"},
           "http": {"method", "url", "host", "internal", "sends_to", "link"}, "sql": {"statement", "code", "verb", "db"},
           "payment": {"amount", "currency", "payee", "new_payee", "payees"},
           "email": {"to", "domains", "attachments", "recipients"}, "mcp": {"server", "tool", "args", "run", "branch"},
           "browser": {"action", "url", "scheme", "host", "internal", "sends_to"},
           "a2a": {"sender", "receiver", "route", "skills", "kinds", "hosts", "size", "modality", "projector",
                   "weights"},
           "app": set(), "unknown": {"run"}, "harness": set()}
for _fields in CLASSES.values():
    _fields.add("target")
MAX_REPEAT = 1000   # RE2's limit for {n,m}
WS = "\\t\\n\\f\\r "   # RE2's \s; Python's also has \v
_ESCAPES = set("dDwWsSbAntrfv")   # not \B: RE2 also finds one between the bytes of a character
_CLASS_ESCAPES = set("dDwWsntrfv")
_OPS = {_sre_c.LITERAL, _sre_c.NOT_LITERAL, _sre_c.ANY, _sre_c.IN, _sre_c.BRANCH, _sre_c.SUBPATTERN,
        _sre_c.MAX_REPEAT, _sre_c.MIN_REPEAT, _sre_c.AT}
_ATS = {_sre_c.AT_BEGINNING, _sre_c.AT_END, _sre_c.AT_BOUNDARY, _sre_c.AT_BEGINNING_STRING}


_sorted_json = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode   # not built per call


def canonical(pol):
    # lean: plain sorted-key JSON; switch to tracekit.format.canon (JCS) once it lands on main
    return _sorted_json(pol)


def policy_hash(pol):
    return "sha256:" + hashlib.sha256(canonical(pol).encode("utf-8")).hexdigest()


def subject_labels(pol):
    """{rule id: label} of the rules whose labels a rule on LABELS_FIELD reads: each rule's non-empty label, but a run
    condition rule's (`when`) and another LABELS_FIELD rule's, which wait on the subject or follow from it. The
    engine and both verifiers read the subject by this (labels_subject; sdk/typescript/src/verify/labels.ts follows
    it, docs/format-v2.md's run labels)."""
    return {r["id"]: r["label"] for sec in SECTIONS for r in pol.get(sec, []) if isinstance(r.get("label"), str)
            and r["label"] and "when" not in r and r.get("field") != LABELS_FIELD}


def labels_subject(rule_ids, labels):
    """The subject a rule on LABELS_FIELD reads of a decision naming `rule_ids`: the labels `labels` (subject_labels')
    gives them, each once, sorted by code point and joined by a space (`background_spawn egress`), so one pattern can
    name two of them; "" when none has one, which no such rule reads."""
    return " ".join(sorted({labels[i] for i in rule_ids if i in labels}))


def anycase(rule):
    """Whether the engine matches a rule's pattern and unless in any case: an a2a rule's (the names it reads are
    lower-cased, classes.a2a_fields) and one's on the `tracekit` field (casefolded as a path is), never one's on
    LABELS_FIELD, which reads the policy's own labels as written. Lint keeps them ASCII: RE2 and the fallback engine
    fold other letters apart."""
    return rule.get("field") != LABELS_FIELD and (rule.get("class") == "a2a" or rule.get("field") == "tracekit")


def translate(pattern):
    """Check the lexical subset and return the pattern for the `regex` module: `$` means end of text and `\\s`
    excludes \\v, as in RE2, and a plain group captures nothing (no match's groups are read, and the module searches
    faster without: TK-D014's 284, TK-D002's 24). Raises PolicyError for syntax RE2 lacks or reads differently."""
    out, i, n, cls = [], 0, len(pattern), None
    while i < n:
        c = pattern[i]
        if c == "\\":
            e = pattern[i + 1:i + 2]
            if e == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", pattern[i + 2:i + 4]):
                out.append(pattern[i:i + 4])
                i += 4
                continue
            if not e or (e.isalnum() and e not in (_CLASS_ESCAPES if cls is not None else _ESCAPES)) or not e.isascii():
                raise PolicyError(f"escape \\{e} is outside the RE2 subset")
            out.append({"s": WS if cls is not None else f"[{WS}]", "S": f"[^{WS}]"}.get(e, pattern[i:i + 2]))
            i += 2
            continue
        if cls is not None:
            if c == "[":
                raise PolicyError("nested sets and [: :] classes are outside the RE2 subset; escape a literal [")
            if c == "]" and i > cls:
                cls = None
        elif c == "[":
            cls = i + 1 + (pattern[i + 1:i + 2] == "^")   # a ] right after [ or [^ is literal
            out.append(pattern[i:cls])
            i = cls
            continue
        elif c == "(" and pattern.startswith("(?", i) and not pattern.startswith(("(?:", "(?P<"), i):
            raise PolicyError("only (?: and (?P< groups are allowed (no flags, lookaround or comments)")
        elif c == "(" and not pattern.startswith("(?", i):
            c = "(?:"
        elif c == "{" and not re.match(r"\{\d+(,\d*)?\}", pattern[i:]):
            raise PolicyError("a literal { must be escaped, and a repeat needs a lower bound")
        elif c == "$":
            c = "\\Z"
        out.append(c)
        i += 1
    return "".join(out)


def _walk(items, room=MAX_REPEAT):
    """`room`: what RE2 still allows a nested repeat count (the product of nested counts is at most MAX_REPEAT)."""
    for op, av in items:
        if op not in _OPS or (op == _sre_c.AT and av not in _ATS):
            raise PolicyError("lookaround, backreferences, atomic groups, possessive repeats and \\Z are outside the RE2 subset")
        if op in (_sre_c.MAX_REPEAT, _sre_c.MIN_REPEAT):
            count = av[0] if av[1] == _sre_c.MAXREPEAT else av[1]
            if count > room:
                raise PolicyError(f"repeat counts above {MAX_REPEAT}, nested ones multiplied, are outside the RE2 subset")
            _walk(av[2], room // max(count, 1))
        elif op == _sre_c.SUBPATTERN:
            _walk(av[-1], room)
        elif op == _sre_c.BRANCH:
            for b in av[1]:
                _walk(b, room)
        elif op == _sre_c.IN and av[:1] == [(_sre_c.NEGATE, None)] and any(
                {(_sre_c.CATEGORY, a), (_sre_c.CATEGORY, b)} <= set(av) for a, b in _COMPLEMENTS):
            raise PolicyError("a negated class of an escape and its complement ([^\\w\\W]) matches nothing, and the "
                              "fallback engine reads it as any character")


_COMPLEMENTS = ((_sre_c.CATEGORY_DIGIT, _sre_c.CATEGORY_NOT_DIGIT), (_sre_c.CATEGORY_WORD, _sre_c.CATEGORY_NOT_WORD))


# cached: a pure check, and most of a build's time, which checks every pattern of a pack and of the packs it extends
# again each time (a viewer, a report and each signer start build them); a raise is not cached
@functools.lru_cache(maxsize=4096)
def check_pattern(pattern):
    """Raise PolicyError unless the pattern is in the RE2 subset and has no super-linear nested repeat."""
    translate(pattern)
    try:
        check_regex(pattern)
    except re.error as e:
        raise PolicyError(f"bad regex: {e}") from e
    _walk(parsed(pattern))


@functools.lru_cache(maxsize=4096)
def _lint_pattern(pattern, labels=False):
    """check_pattern, and that the engines compile `pattern`: the fallback (the regex module, as engine._backend
    compiles it) as written and in any case, as it raises on some RE2 and sre take (an any-case class of every
    character, `[^\\w\\W]`: AttributeError), which would stop a signer on it; with `labels` (a rule on LABELS_FIELD),
    the verifiers' linear search too (linear.Pattern: its program's size), so the signer refuses what they would."""
    check_pattern(pattern)
    try:
        import regex
    except ImportError:   # no fallback engine here to run it
        regex = None
    for flags in (0, regex.IGNORECASE) if regex else ():
        try:
            regex.compile(translate(pattern), regex.ASCII | regex.V0 | flags)
        except Exception as e:
            raise PolicyError(f"the fallback engine can't compile it{' in any case' * bool(flags)} "
                              f"({type(e).__name__})") from None
    if labels:
        from . import linear
        linear.Pattern(pattern)


MAX_EXACT = 64   # strings an exact set of the literal walk may hold before it gives up on exactness


@functools.lru_cache(maxsize=4096)   # a tuple or None, read never changed: shared (issue 769)
def literals(pattern):
    """The prefilter of a checked pattern: a tuple of lower-case ASCII strings of two or more characters, one of which
    is in the lower-cased text of every match (so a subject holding none of them can't match), or None when the
    pattern has no such set. Case variants fold (`[Mm][Ee]` is "me"); a class of more than eight characters, an
    optional or repeated part and any non-ASCII character end a literal run. A string holding another of the set is
    left out: the shorter one is in every subject the longer one is."""
    items = parsed(pattern)
    exact, req = _seq(items)
    req = exact if exact is not None else req
    if not req or min(map(len, req)) < 2:
        return None
    if (after := _after_prefix(items)) is not None and all(any(s in p for p in after[0]) for s in req):
        req = after[1]   # (every string was the start the engine already checks: what the matches hold past it)
    return tuple(sorted(s for s in req if not any(t != s and t in s for t in req)))


def _after_prefix(items):
    """(the strings every match of a pattern anchored at its start begins with, a set one string of which every match
    holds past them: _seq's choice for each alternative of its top level, joined), or None when an alternative isn't
    anchored (`^`) or holds nothing of two characters or more past its start."""
    alts = items[0][1][1] if len(items) == 1 and items[0][0] == _sre_c.BRANCH else [items]
    starts, held = set(), set()
    for alt in alts:
        alt = list(alt)
        if not alt or alt[0] != (_sre_c.AT, _sre_c.AT_BEGINNING):
            return None
        start, k = {""}, 1
        while k < len(alt) and (ex := _node(*alt[k])[0]) is not None and len(prod := {a + b for a in start for b in ex}) <= PREFIX_MAX:
            start, k = prod, k + 1
        exact, found = _found(alt[k:])
        sets = [s for s in ([exact] if exact is not None else found) if s and min(map(len, s)) >= 2]
        if not sets:
            return None
        starts |= start
        held |= max(sets, key=lambda s: (min(map(len, s)), -len(s)))
    return starts, held


PREFIX_MAX = 256   # the most strings compile.prefixes gives a pattern (str.startswith reads them in one call)


@functools.lru_cache(maxsize=4096)   # a tuple or None, read never changed: shared (issue 769)
def prefixes(pattern):
    """The lower-case strings every match of a checked pattern starts with: a tuple, one of which starts each subject
    it matches (`^(?:curl|wget)( |$)` gives curl and wget), or None when an alternative of its top level isn't anchored
    (`^`) and then exact for a character or more, or they are over PREFIX_MAX. The engine searches a rule only in a
    subject that starts with one (Engine.decide), a look at its first characters."""
    items = list(parsed(pattern))
    alts = items[0][1][1] if len(items) == 1 and items[0][0] == _sre_c.BRANCH else [items]
    out = set()
    for alt in alts:
        alt = list(alt)
        if not alt or alt[0] != (_sre_c.AT, _sre_c.AT_BEGINNING):
            return None
        out |= _prefix(alt[1:])[0]
        if "" in out or len(out) > PREFIX_MAX:
            return None
    return tuple(sorted(s for s in out if not any(t != s and s.startswith(t) for t in out)))


def _prefix(items):
    """(strings, whole) of a sequence: every match starts with one of `strings` (lower case), and with `whole` is one."""
    run = {""}
    for op, av in items:
        if op == _sre_c.AT:   # zero width
            continue
        if op == _sre_c.SUBPATTERN:
            ex, whole = _prefix(list(av[-1]))
        elif op == _sre_c.BRANCH:
            parts = [_prefix(list(b)) for b in av[1]]
            ex, whole = set().union(*(p for p, _ in parts)), all(w for _, w in parts)
        else:
            ex, _ = _node(op, av)
            whole = ex is not None
        if ex is None:
            return run, False
        prod = {a + b for a in run for b in ex}
        if len(prod) > PREFIX_MAX:
            return run, False
        run = prod
        if not whole:
            return run, False
    return run, True


@functools.lru_cache(maxsize=4096)   # a tuple or None, read never changed: shared (issue 769)
def requirements(pattern):
    """A finer prefilter of a checked pattern whose top level holds a group of alternatives (`^(psql…|sqlite3…)`): per
    alternative, each set of lower-case strings of two or more characters one of which every match through it holds
    (literals() keeps one set of a sequence, and the union of the alternatives'), so a subject that holds a string of
    each set of no alternative can't match; None for another pattern, or when an alternative has no such set."""
    items = list(parsed(pattern))
    for k, (op, av) in enumerate(items):
        if op == _sre_c.SUBPATTERN and len(av[-1]) == 1 and av[-1][0][0] == _sre_c.BRANCH:
            alts = av[-1][0][1][1]
        elif op == _sre_c.BRANCH:
            alts = av[1]
        else:
            continue
        out = []
        for alt in alts:   # the group read as this alternative, in its place
            exact, found = _found(items[:k] + list(alt) + items[k + 1:])
            sets = [tuple(sorted(s)) for s in ([exact] if exact is not None else found) if min(map(len, s)) >= 2]
            if not sets or not all(t.isascii() for one in sets for t in one):   # (a subject is read casefolded)
                return None
            out.append(tuple(sets))
        return tuple(out)
    return None


def _seq(items):
    """(exact, required) of a sequence: every string it can match when that set is small (else None), and a set one of
    which every match contains (None: no such set)."""
    exact, found = _found(items)
    return (exact, None) if exact is not None else (None, max(found, key=lambda s: (min(map(len, s)), -len(s))))


def _found(items):
    """(exact, found) of a sequence: every string it can match when that set is small (else None), and else the sets
    one string of each of which every match contains."""
    run, found, exact = {""}, [], True
    for op, av in items:
        ex, req = _node(op, av)
        prod = {a + b for a in run for b in ex} if ex is not None else None
        if prod is not None and len(prod) <= MAX_EXACT:
            run = prod
            continue
        exact = False
        found.append(run)
        run = set(ex) if ex is not None else {""}
        if req is not None:
            found.append(req)
    if exact:
        return frozenset(run), []
    found.append(run)
    return None, found


def _shared(cands):
    """One set of each alternative's candidates (`cands`: per alternative, the sets one string of each of which its
    every match holds), joined: per alternative the set most alternatives have too, then _seq's choice (the longest
    shortest string, then the fewest strings), so a group whose alternatives name the same strings gets those once.
    None when an alternative has no set without the empty string."""
    cands = [[frozenset(c) for c in alt if c and "" not in c] for alt in cands]
    if not all(cands):
        return None
    # a set of a string under two characters is no prefilter (literals): shared or not, it is chosen last
    shared = collections.Counter(c for alt in cands for c in set(alt) if min(map(len, c)) >= 2)
    return set().union(*(max(alt, key=lambda c: (min(map(len, c)) >= 2, shared[c], min(map(len, c)), -len(c)))
                         for alt in cands))


def _node(op, av):
    if op == _sre_c.LITERAL:
        return ({chr(av).lower()}, None) if av < 128 else (None, None)
    if op == _sre_c.AT:
        return {""}, None
    if op == _sre_c.IN:
        chars = set()
        for kind, v in av:
            if kind == _sre_c.LITERAL and v < 128:
                chars.add(chr(v).lower())
            elif kind == _sre_c.RANGE and v[1] < 128 and v[1] - v[0] < 26:
                chars.update(chr(c).lower() for c in range(v[0], v[1] + 1))
            else:   # NEGATE, a category (\d, \s, \w), a wide range or a non-ASCII character
                return None, None
        return (chars, None) if len(chars) <= 8 else (None, None)
    if op == _sre_c.SUBPATTERN:
        return _seq(av[-1])
    if op == _sre_c.BRANCH:
        parts = [_found(b) for b in av[1]]
        if all(ex is not None for ex, _ in parts) and len(set().union(*(ex for ex, _ in parts))) <= MAX_EXACT:
            return set().union(*(ex for ex, _ in parts)), None
        return None, _shared([[ex] if ex is not None else found for ex, found in parts])
    if op in (_sre_c.MAX_REPEAT, _sre_c.MIN_REPEAT):
        lo, hi, items = av
        ex, req = _seq(items)
        if ex is not None and hi <= 2:   # x? and x{1,2}: their exact strings
            out = {""} if lo == 0 else set()
            for k in range(max(lo, 1), hi + 1):
                out |= {"".join(p) for p in itertools.product(ex, repeat=k)}
            if len(out) <= MAX_EXACT:
                return out, None
        if lo == 0:
            return None, None
        return None, (ex if ex is not None else req)
    return None, None   # ANY, NOT_LITERAL


def _read(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    # always the built-in subset, never PyYAML: a policy must mean the same on every signer (PyYAML would keep the last
    # of two duplicate keys and expand anchors and merge keys the subset rejects)
    return yamlmini.loads(text) if path.endswith((".yaml", ".yml")) else json.loads(text)


def tools(path):
    """The `tools:` map build(path) would give, read from the file and the files it extends without linting or
    compiling a rule: what a caller that only classes a tool name needs. ValueError when a file can't be read."""
    try:
        pol = _read(path)
        base = pol.get("extends")
        parents = [tools(os.path.join(os.path.dirname(path), b))
                   for b in (base if isinstance(base, list) else [base] if base else [])]
        return {k: v for t in parents + [pol.get("tools", {})] for k, v in t.items()}
    except (OSError, AttributeError, TypeError, ValueError, RecursionError) as e:
        raise ValueError(f"{path}: {e}") from None


def _quote_hint(key, *values, listed=False):
    """How to fix a yes/no/on/off (or true/false) left unquoted where text belongs: the policy reader takes them as
    YAML 1.1 booleans, as PyYAML does. "" when no value is a bool."""
    b = next((v for v in values if isinstance(v, bool)), None)
    if b is None:
        return ""
    words, word = ("yes, on or true", "yes") if b else ("no, off or false", "no")
    return f" (an unquoted {words} reads as {str(b).lower()}; quote it: {key}: {f'[{word!r}]' if listed else repr(word)})"


def build(path, seen=(), _resolve=None):
    """Return (effective_policy, errors). `extends` names a relative file, or a list of them merged in order; the
    result records each parent's policy_hash. `_resolve` is the function used to resolve each `extends:` target
    (default: `build` itself); `build_cached` passes its own memoized resolver instead, so plain `build(path)` calls
    keep behaving exactly as before."""
    _resolve = _resolve or build
    try:
        pol = _read(path)
    except Exception as e:   # OSError, JSON or YAML syntax: all reported as lint errors
        return {}, [f"{path}: {e}"]
    if not isinstance(pol, dict):
        return {}, [f"{path}: not a mapping"]
    errors = [f"{path}: unknown key {k!r}" for k in sorted(set(pol) - TOP_KEYS)]
    for sec in SECTIONS + DETECT:
        if not isinstance(pol.get(sec, []), list):
            errors.append(f"{path}: {sec} must be a list")
            pol[sec] = []
    if not isinstance(pol.get("tools", {}), dict):
        errors.append(f"{path}: tools must map tool names to classes")
        pol["tools"] = {}
    if not (isinstance(pol.get("untrusted", []), list) and all(isinstance(u, str) for u in pol.get("untrusted", []))):
        errors.append(f"{path}: untrusted must list tool classes and tool name globs"
                      + _quote_hint("untrusted", *(pol["untrusted"] if isinstance(pol["untrusted"], list) else []), listed=True))
        pol["untrusted"] = []
    for key in ("handoffs", "structured_output"):   # tool names reconciliation reads in its own way
        if not (isinstance(pol.get(key, []), list) and all(isinstance(h, str) for h in pol.get(key, []))):
            errors.append(f"{path}: {key} must list tool name globs"
                          + _quote_hint(key, *(pol[key] if isinstance(pol[key], list) else []), listed=True))
            pol[key] = []
        for h in pol.get(key, []):
            if len(re.sub(r"\[[^]]*\]|[*?]", "", h)) < 3:   # a glob this loose names any tool
                errors.append(f"{path}: {key} entry {h!r} is too loose: name the tools exactly")
    explains = pol.get("explains", [])
    if not (isinstance(explains, list) and all(
            isinstance(x, dict) and len(set(x) & {"tool", "label"}) == 1 and set(x) <= {"tool", "label", "hosts"}
            and isinstance(x.get("tool", x.get("label")), str) and isinstance(x.get("hosts"), list) and x["hosts"]
            and all(isinstance(h, str) and h for h in x["hosts"]) for x in explains)):
        hosts = [h for x in explains if isinstance(x, dict) and isinstance(x.get("hosts"), list) for h in x["hosts"]] \
            if isinstance(explains, list) else []
        errors.append(f"{path}: explains must list {{tool or label, hosts: [host globs]}}: the hosts a tool's own "
                      f"dependencies reach ({wiki_url('docs/egress.md', 'explains')})" + _quote_hint("hosts", *hosts, listed=True))
        pol["explains"] = []
    base = pol.pop("extends", None)
    parents = []
    for b in base if isinstance(base, list) else [] if base is None else [base]:
        if not isinstance(b, str) or posixpath.isabs(b) or ntpath.isabs(b) or b.startswith("~"):
            errors.append(f"{path}: extends must be a relative path; the compiled policy names the parent by hash")
        elif os.path.realpath(os.path.join(os.path.dirname(path), b)) in seen + (os.path.realpath(path),):
            errors.append(f"{path}: extends loop at {b}")
        else:
            parent, perr = _resolve(os.path.join(os.path.dirname(path), b), seen + (os.path.realpath(path),))
            errors += perr
            parents.append(parent)
    if parents:
        own = {r.get("id") for sec in SECTIONS for r in pol.get(sec, []) if isinstance(r, dict)}
        merged = {k: v for p in parents for k, v in p.items() if k not in SECTIONS + ("extends",)}
        merged.update({k: v for k, v in pol.items() if k not in SECTIONS})
        merged["tools"] = {k: v for p in parents + [pol] for k, v in p.get("tools", {}).items()}
        untrusted = list(dict.fromkeys(u for p in parents + [pol] for u in p.get("untrusted", [])))
        if untrusted:
            merged["untrusted"] = untrusted
        explains = [x for p in parents + [pol] for x in p.get("explains", [])]
        if explains:
            merged["explains"] = [x for i, x in enumerate(explains) if x not in explains[:i]]
        for key in ("handoffs", "structured_output"):
            if any(key in p for p in parents + [pol]):
                merged[key] = list(dict.fromkeys(h for p in parents + [pol] for h in p.get(key, [])))
        for sec in SECTIONS:
            rules = [r for p in parents for r in p.get(sec, []) if isinstance(r, dict) and r.get("id") not in own]
            # a rule two parents both carry (TK-P003 in server-net and browser) is kept once
            merged[sec] = [r for i, r in enumerate(rules) if r not in rules[:i]] + pol.get(sec, [])
        for sec in DETECT:   # by id (respond: by trigger): a deployment adds a sequence and keeps the pack's
            mine = {item_id(x) for x in pol.get(sec, [])}
            items = [x for p in parents for x in p.get(sec, []) if item_id(x) not in mine]
            items = [x for i, x in enumerate(items) if x not in items[:i]] + pol.get(sec, [])
            if items:
                merged[sec] = items
        merged["extends"] = [policy_hash(p) for p in parents] if isinstance(base, list) else policy_hash(parents[0])
        pol = merged
    return pol, errors + ([] if not errors and _released(pol, path) else _lint(pol, path))


PACKS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "packs")
# Each bundled pack's policy_hash as released: its build with every parent merged in, so a change to the pack or to
# any pack it extends gives another hash. The lint of a policy depends on nothing else, and the release test
# (tests/test_policy2.py, Compile) lints each pack in full and fails while a hash here is not its pack's; so a bundled
# pack that builds to its hash here is one already linted clean, and build skips the lint, most of a signer's start
# (issue 769). An edited installed pack, a copy elsewhere, a user pack or one extending a bundled pack is linted.
RELEASED = {
    "browser.yaml": "sha256:d5a4054654ebff3680c3840fcaea5c6842748137e7dd28444d3f212aff53a934",
    "coding.yaml": "sha256:ef2efbc15c91240d83aca00b27e5af62225369b155a4fe6d8925383c6f3ca5e4",
    "dev.yaml": "sha256:d4bd2a3f71d970a2da132b98d3c9fa7c16a6525ad4343699ed72ccf6a620d950",
    "server-cloud.yaml": "sha256:eec297914f50b4983ee815b86a951bf52f2eeb0f7572b4433a670f73ca31ae0b",
    "server-comms.yaml": "sha256:a2aec58f79bc3682290943b0ce818df9d2b02948610849a2669e1b2fc89cc9e1",
    "server-core.yaml": "sha256:23ef0dc69b5b9de28fd739d46985cae33e7814992871b1c44543d9188706f431",
    "server-data.yaml": "sha256:445e1333f93fb3e5837b670e8778bbf59eccc0e8de1a14d65b87e45f9f58271f",
    "server-net.yaml": "sha256:721dd1cffea3fbaa24b2b481b028c5c2e1de523aa260b5513c800c96527bdf88",
    "server.yaml": "sha256:59476039f55deba5d18f5bceb7b4efec29bad471dc4e522ec5678776c6c24889",
    "strict.yaml": "sha256:e59185d6cfd6baeba83ff1f42009a03f6741878068595db05e9c42ee6de3fe5c",
}


def _released(pol, path):
    """True for a bundled pack, in the packs folder itself, that builds to its hash in RELEASED."""
    name = os.path.basename(path)
    return (name in RELEASED and os.path.dirname(os.path.realpath(path)) == os.path.realpath(PACKS)
            and policy_hash(pol) == RELEASED[name])

def item_id(x):
    """The id a detection entry is merged and named by: a respond entry's trigger, anything else's id."""
    return x.get("trigger" if "trigger" in x else "id") if isinstance(x, dict) else None


def _lint(pol, path):
    errors, ids = [], set()
    tools = pol.get("tools", {})
    for tool, cls in tools.items():
        if cls not in CLASSES:
            errors.append(f"{path}: tool {tool!r} has unknown class {cls!r}")
    if pol.get("unknown_tools", "allow") not in SECTIONS + ("allow",):
        errors.append(f"{path}: unknown_tools must be allow, flag, ask or deny")
    if pol.get("on_parse_error", "ask") not in ("ask", "deny"):
        errors.append(f"{path}: on_parse_error must be ask or deny")
    if "label_inherit_s" in pol and not _int(pol["label_inherit_s"], 0, MAX_WINDOW):   # (labels.labels_for)
        errors.append(f"{path}: label_inherit_s must be whole seconds from 0 to {MAX_WINDOW}: how long a run's labels "
                      "stay with its requester after it ends")
    if pol.get("oversize", "deny") not in ("ask", "deny"):   # (deny, or left out: TK-OVERSIZE takes its rule's section)
        errors.append(f"{path}: oversize must be ask or deny")
    for sec in SECTIONS:
        for r in pol.get(sec, []):
            if not isinstance(r, dict) or not isinstance(r.get("id"), str) or not isinstance(r.get("pattern"), str):
                hint = next((h for k in ("id", "pattern") if (h := _quote_hint(k, r.get(k)))), "") if isinstance(r, dict) else ""
                errors.append(f"{path}: {sec} rule needs a string id and pattern: {r!r}{hint}")
                continue
            where = f"{path}: {sec} rule {r['id']}"
            errors += [f"{where}: unknown key {k!r}" for k in sorted(set(r) - RULE_KEYS)]
            errors += [f"{where}: {k} must be a string{_quote_hint(k, r[k])}"
                       for k in sorted(set(r) & RULE_KEYS - {"approval", "unless_cli", "when"}) if not isinstance(r[k], str)]
            if "unless_cli" in r:
                errors += [f"{where}: unless_cli: {e}" for e in _lint_cli(r)]
            if "when" in r:
                errors += [f"{where}: {e}" for e in _lint_when(r, sec, pol)]
            if "mode" in r and not (sec == "ask" and r["mode"] in ("shadow", "enforce")):
                errors.append(f"{where}: mode is shadow or enforce, on an ask rule (shadow: it records the calls it "
                              "would hold, as a flag, and holds none)")
            if r.get("from", "untrusted") != "untrusted":
                errors.append(f"{where}: from must be untrusted")
            if isinstance(r.get("remedy"), str):
                errors += [f"{where}: remedy {e}" for e in _lint_remedy(r["remedy"], sec)]
            if "approval" in r and (sec != "ask" or not isinstance(r["approval"], dict) or not r["approval"]
                                    or any(v not in APPROVAL.get(k, ()) for k, v in r["approval"].items()
                                           if k != "agent")):
                errors.append(f"{where}: approval must be {{executor?: t1|t2, passkey?: required, agent?, grant?: "
                              "payment.send}, on an ask rule")
            elif r.get("approval", {}).get("grant") and r["approval"].get("passkey") == "required":
                errors.append(f"{where}: approval.grant on a passkey rule: each of its calls needs a person's passkey, "
                              "so no grant releases them")
            elif "agent" in r.get("approval", {}):
                errors += [f"{where}: approval.agent: {e}" for e in _lint_agent(r)]
            if r["id"] in ids:
                errors.append(f"{where}: duplicate id")
            if r["id"] in RESERVED_IDS or r["id"].startswith("TK-APPROVAL-"):
                errors.append(f"{where}: the engine or the signer gives a decision this id itself; name the rule "
                              "another way")
            ids.add(r["id"])
            for key in ("pattern", "unless", "tool"):
                try:
                    if isinstance(r.get(key), str):
                        _lint_pattern(r[key], key != "tool" and r.get("field") == LABELS_FIELD)
                        if key == "unless" and all(re.search(translate(r[key]), s, re.ASCII) for s in ("", "\0\n")):
                            errors.append(f"{where}: can never fire: unless matches every subject")
                        if key != "tool" and anycase(r) and not r[key].isascii():
                            errors.append(f"{where}: {key}: it is matched in any case, where RE2 and the fallback "
                                          "engine fold letters outside ASCII apart: spell it in ASCII")
                except PolicyError as e:
                    errors.append(f"{where}: {key}: {e}")
            cls, field = r.get("class"), r.get("field")
            if cls is not None and cls not in CLASSES:
                errors.append(f"{where}: unknown class {cls!r}")
            elif cls is not None and field not in (None, LABELS_FIELD) and field not in CLASSES[cls]:
                errors.append(f"{where}: can never fire: class {cls} has no field {field!r}")
            elif cls not in (None, "unknown") and cls not in tools.values():
                errors.append(f"{where}: can never fire: no tool maps to class {cls}")
    labels = {r.get("label") for sec in SECTIONS for r in pol.get(sec, []) if isinstance(r, dict)}
    for x in pol.get("explains", []):
        if "label" in x and x["label"] not in labels:
            errors.append(f"{path}: explains {x['label']!r}: no rule has this label")
        errors += [f"{path}: explains host {h!r} is too loose: {why}" for h in x["hosts"] if (why := _loose_host(h))]
    return errors + _lint_detect(pol, path) + _lint_approver(pol, path)


def _lint_approver(pol, path):
    """The errors of `approval_agent: {mode, rules, run: {clean}, veto_s?}`: the operator's opt-in to the AI approver,
    rule by rule from APPROVER_RULES, each an ask rule here that nothing else makes a person's (_never_approver)."""
    a = pol.get("approval_agent")
    if a is None:
        return []
    where = f"{path}: approval_agent"
    if not isinstance(a, dict) or not set(a) <= APPROVER_KEYS:
        return [f"{where} takes {sorted(APPROVER_KEYS)}"]
    errors = [f"{where}: {e}" for bad, e in (
        (a.get("mode") not in ("shadow", "enforce"), "mode must be shadow or enforce"),
        ("veto_s" in a and not _int(a["veto_s"], 1), "veto_s must be a positive integer (seconds)"),
        (not (isinstance(a.get("run"), dict) and set(a["run"]) == {"clean"} and isinstance(a["run"]["clean"], list)
              and a["run"]["clean"] and len(set(map(str, a["run"]["clean"]))) == len(a["run"]["clean"])
              and set(a["run"]["clean"]) <= set(APPROVER_LABELS)),
         f"run must be {{clean: [{', '.join(APPROVER_LABELS)}]}}: the run labels under which people answer every "
         "hold"),
        (not (isinstance(a.get("rules"), list) and a["rules"] and all(isinstance(i, str) for i in a["rules"])),
         "rules must list rule ids")) if bad]
    rules = {r["id"]: (sec, r) for sec in SECTIONS for r in pol.get(sec, [])
             if isinstance(r, dict) and isinstance(r.get("id"), str)}
    for i in a.get("rules") if isinstance(a.get("rules"), list) else ():
        why = isinstance(i, str) and _never_approver(i, *rules.get(i, (None, None)), pol)
        if why:
            errors.append(f"{where}: {i}: {why}: people answer it")
    return errors


def _never_approver(rid, sec, rule, pol):
    """Why rule `rid` (in section `sec` of `pol`, None when not a rule of it) can't be an AI approver's, or None."""
    rule, approval = rule or {}, (rule or {}).get("approval") or {}
    return ("a deny rule: no one approves its calls" if sec == "deny" else
            "a `from: untrusted` rule" if "from" in rule else
            NEVER_APPROVER.get(rid) or
            ("a payment rule" if _money(rule, pol) else
             "one of Tracekit's own guardrails" if rule.get("field") == "tracekit" else
             "a push" if rule.get("field") == "push" else
             "a passkey rule" if approval.get("passkey") else
             "it has an approval.agent of its own: bound it there or here, not both" if "agent" in approval else
             f"not on the reviewed list of rules an AI approver may answer ({', '.join(APPROVER_RULES)})"
             if rid not in APPROVER_RULES else
             ("on_parse_error denies it in this policy" if pol.get("on_parse_error", "ask") != "ask" else None)
             if rid == "TK-SHELL-PARSE" else
             "not an ask rule of this policy" if sec != "ask" else None))


def _money(rule, pol):
    """Whether `rule` moves money: class payment, or no class and a tool the policy maps to payment."""
    if rule.get("class") == "payment":
        return True
    try:
        return "class" not in rule and "tool" in rule and any(
            re.fullmatch(rule["tool"], t) for t, c in pol.get("tools", {}).items() if c == "payment")
    except (re.error, TypeError):
        return False


def _lint_cli(rule):
    """The errors of a shell rule's unless_cli: a list of {command, flag?, without?, alone?, required?}; `command` a
    pattern whose first word names a program (one with no grammar in policy2/grammars is a warning: its commands read
    as text), matched against the whole `program subcommand ...`; `required` true: a command of that program the
    grammar can't read is never exempt."""
    from .grammar import program_of
    if rule.get("class") != "shell" or rule.get("field") not in (None, "argv", "push", "publish"):
        return ["reads a shell command's words: class shell, field argv (or none), push or publish"]
    entries = rule["unless_cli"]
    if not isinstance(entries, list) or not entries:
        return ["must list {command, flag?, without?, alone?, required?}"]
    errors = []
    for e in entries:
        if not isinstance(e, dict) or not set(e) <= CLI_KEYS or not isinstance(e.get("command"), str):
            errors.append(f"{e!r}: takes command (a string), flag, without, alone and required")
            continue
        if not program_of(e["command"]):
            errors.append(f"{e['command']!r}: its first word names no program")
        try:
            _lint_pattern(e["command"])
        except PolicyError as x:
            errors.append(f"{e['command']!r}: {x}")
        if "flag" in e and not (isinstance(e["flag"], str) and _FLAG.fullmatch(e["flag"])):
            errors.append(f"{e['command']!r}: flag must be one flag's name (--draft)")
        if "without" in e and not (isinstance(e["without"], list) and all(isinstance(x, str) and _FLAG.fullmatch(x)
                                                                          for x in e["without"])):
            errors.append(f"{e['command']!r}: without must list flags' names")
        if e.get("alone", True) is not True:
            errors.append(f"{e['command']!r}: alone is true or left out")
        if e.get("required", True) is not True:
            errors.append(f"{e['command']!r}: required is true or left out")
        if "flag" not in e and "without" not in e and not e.get("alone"):
            errors.append(f"{e['command']!r}: exempts every use of the command: name a flag, without or alone")
    return errors


def _lint_when(rule, sec, pol):
    """The errors of a rule's run condition, `when: {run_has: [label, ...]}`: on an ask or flag rule, labels of
    RUN_LABELS, each once, each one a source in the policy can set; a rule with one carries no run label itself."""
    w, errors = rule["when"], []
    if sec == "deny":
        errors.append("when is for ask and flag rules: a deny rule applies always")
    if not (isinstance(w, dict) and set(w) == {"run_has"} and isinstance(w["run_has"], list) and w["run_has"]
            and all(isinstance(x, str) and x in RUN_LABELS for x in w["run_has"])
            and len(set(w["run_has"])) == len(w["run_has"])):
        return errors + [f"when must be {{run_has: [label, ...]}}, each label once, of {', '.join(RUN_LABELS)}"]
    live = {r.get("label") for s in ("ask", "flag") for r in pol.get(s, []) if isinstance(r, dict)}
    errors += [f"when: {x} can never be set: no ask or flag rule has `label: {x}`" for x in w["run_has"]
               if x != "untrusted_content" and x not in live]
    if rule.get("label") in RUN_LABELS:
        errors.append(f"a rule with when can't have label {rule['label']}: it would set what it reads")
    return errors


def _lint_remedy(text, sec):
    """The errors of a rule's `remedy`: on a deny or ask rule, one plain sentence of at most MAX_REMEDY characters
    that says what to do, in the present tense."""
    return [e for bad, e in (
        (sec == "flag", "is for a deny or ask rule: a flagged call runs"),
        (len(text) > MAX_REMEDY, f"is over {MAX_REMEDY} characters: say what to do in one sentence"),
        (not re.fullmatch(r"[A-Z][^\x00-\x1f\x7f]*\.", text), "is one line that starts with a capital letter and ends "
                                                             "with a period"),
        (bool(_HEDGE.search(text)), "says what to do, in the present tense (`Push without --force.`), not what one "
                                    "should, could or might do")) if bad]


# lean: a short built-in list of public suffixes of two or more labels (from the Public Suffix List,
# publicsuffix.org); vendor the full list once a policy needs a suffix that isn't here
PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.br", "co.in",
    "github.io", "githubusercontent.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev", "herokuapp.com",
    "azurewebsites.net", "cloudfront.net", "appspot.com", "s3.amazonaws.com"})


def _loose_host(glob):
    """Why host glob `glob` is too loose, or None: an exact host is not; a glob needs a dot and two or more labels
    after its last wildcard, and those labels must not be a public suffix anyone can register under, nor a parent of
    one (`*` spans dots when an explains host is matched, so `*.amazonaws.com` covers `*.s3.amazonaws.com`)."""
    if not re.search(r"[*?[]", glob):
        return None
    tail = re.split(r"[*?\]]", glob)[-1]
    labels = tail.split(".")[1:]
    if not tail.startswith(".") or len(labels) < 2 or "" in labels:
        return ("after its last wildcard it needs a dot and two or more labels (*.pythonhosted.org, not *.com or "
                "*pypi.org); or name the hosts")
    t = tail[1:].lower()
    covered = sorted(s for s in PUBLIC_SUFFIXES if s == t or s.endswith("." + t))
    if covered:
        what = (f"{t} is a public suffix" if covered == [t] else
                f"{t} covers the public suffix {', '.join(covered)}, which")
        return f"{what} anyone can register under; name the hosts, or a suffix one owner holds (*.cdn.example.co.uk)"
    return None


def _int(v, lo=0, hi=float("inf")):
    return type(v) is int and lo <= v <= hi


def _lint_detect(pol, path):
    """Errors of the sequences, limits and respond sections. A step or limit names a rule id, a rule's label or `*`
    (every call); it counts only allowed calls and consumed approvals, so a name only deny rules carry never counts."""
    rules = [r for sec in SECTIONS for r in pol.get(sec, []) if isinstance(r, dict) and isinstance(r.get("id"), str)]
    known = {"*"} | {r["id"] for r in rules} | {r["label"] for r in rules if isinstance(r.get("label"), str)}
    live = {"*"} | {n for sec in ("ask", "flag") for r in pol.get(sec, []) if isinstance(r, dict)
                    for n in (r.get("id"), r.get("label"))}
    errors, ids = [], set()
    if (pol.get("sequences") or pol.get("limits")) and pol.get("unknown_tools", "allow") == "allow":
        errors.append(f"{path}: sequences and limits need unknown_tools flag, ask or deny: an unmapped tool's calls "
                      "would count for nothing")
    if len(pol.get("sequences", [])) + len(pol.get("limits", [])) > MAX_DETECT:
        errors.append(f"{path}: at most {MAX_DETECT} sequences and limits together")

    def name(where, n):
        if not isinstance(n, str):
            errors.append(f"{where}: {n!r} is not a rule id or label")
        elif n in pol.get("tools", {}) and n not in known:
            errors.append(f"{where}: {n!r} is a raw tool name; name a rule id or label (the signer's reading of the "
                          "call), which an alias can't dodge")
        elif n not in known:
            errors.append(f"{where}: unknown rule id or label {n!r}")
        elif n not in live:
            errors.append(f"{where}: {n!r} can never count: only deny rules carry it, and a denied call never counts")

    def common(where, x, keys, required):
        errors.extend(f"{where}: unknown key {k!r}" for k in sorted(set(x) - keys))
        errors.extend(f"{where}: needs {k}" for k in required if k not in x)
        if "window" in x and not _int(x["window"], 1, MAX_WINDOW):
            errors.append(f"{where}: window must be whole seconds from 1 to {MAX_WINDOW}")
        if x.get("scope", "run") not in SCOPES:
            errors.append(f"{where}: scope must be one of {', '.join(SCOPES)}")
        if "max" in x and not _int(x["max"], 1, 2 ** 53 - 1):
            errors.append(f"{where}: max must be a positive integer")

    for sec, keys in (("sequences", SEQ_KEYS), ("limits", LIMIT_KEYS)):
        for x in pol.get(sec, []):
            if not isinstance(x, dict) or not isinstance(x.get("id"), str):
                errors.append(f"{path}: {sec} entry needs a string id: {x!r}")
                continue
            where = f"{path}: {sec} {x['id']}"
            if x["id"] in ids or x["id"] in TRIGGERS:
                errors.append(f"{where}: duplicate id (sequences, limits and built-in triggers share names)")
            ids.add(x["id"])
            common(where, x, keys, ("steps", "window") if sec == "sequences" else ("match", "max", "window"))
            if sec == "sequences":
                steps, unless = x.get("steps"), x.get("unless", [])
                if not isinstance(steps, list) or not steps or len(steps) > MAX_STEPS:
                    errors.append(f"{where}: steps must be a list of 1 to {MAX_STEPS} rule ids or labels")
                for n in steps if isinstance(steps, list) else []:
                    name(f"{where}: step", n)
                if not isinstance(unless, list) or not all(isinstance(n, str) and n in known for n in unless):
                    errors.append(f"{where}: unless must list rule ids or labels of this policy")
                continue
            if "match" in x:
                name(f"{where}: match", x["match"])
            s = x.get("sum")
            if ("count" in x) == ("sum" in x) or "count" in x and x["count"] is not True:
                errors.append(f"{where}: needs `count: true` or `sum: {{field, currency_field}}`, not both")
            elif s is not None and not (isinstance(s, dict) and set(s) == {"field", "currency_field"}
                                        and all(isinstance(v, str) for v in s.values())):
                errors.append(f"{where}: sum must be {{field, currency_field}}: argument names, in minor units")
            elif s is not None and x.get("match") == "*":
                errors.append(f"{where}: a sum limit must match a rule id or label, not *: every other call would be "
                              "held for an amount it doesn't have")
    triggers = set()
    for x in pol.get("respond", []):
        if not isinstance(x, dict) or not isinstance(x.get("trigger"), str):
            errors.append(f"{path}: respond entry needs a string trigger: {x!r}")
            continue
        t, where = x["trigger"], f"{path}: respond {x['trigger']}"
        if t in triggers:
            errors.append(f"{where}: duplicate trigger")
        triggers.add(t)
        more, extra = RESPOND_MORE.get(t, set()), set().union(*RESPOND_MORE.values())
        common(where, x, RESPOND_KEYS | extra, ("mode", "action") + (("max",) if "max" in more else ()))
        errors.extend(f"{where}: {t} doesn't read {k!r}: only denied_calls takes max, window and scope, and "
                      "refusal_burst max" for k in sorted(set(x) & extra - more))
        if t not in ids and t not in TRIGGERS:
            errors.append(f"{where}: trigger must be a sequence or limit id or one of {', '.join(TRIGGERS)}")
        if x.get("mode") not in MODES or x.get("action") not in ACTIONS:
            errors.append(f"{where}: mode must be {'|'.join(MODES)} and action {'|'.join(ACTIONS)}")
        if t in NOTIFY_ONLY and (x.get("action") != "notify" or x.get("mode") == "enforce"):
            errors.append(f"{where}: {t} is notify-only: it is never enforced; use mode shadow (or off) and action "
                          "notify")
        if t == "denied_calls" and "window" not in x:
            errors.append(f"{where}: needs window")
        if t == "denied_calls" and _int(x.get("max"), MAX_DENIED + 1, 2 ** 53):
            errors.append(f"{where}: max must be at most {MAX_DENIED}")
        if "cooldown_s" in x and not _int(x["cooldown_s"], 0, MAX_WINDOW):
            errors.append(f"{where}: cooldown_s must be whole seconds from 0 to {MAX_WINDOW}")
        if "suspend" in x:
            errors.append(f"{where}: suspend is an operator's action, never a trigger's: content the agent reads can "
                          "steer every trigger, and the run's owner may be an identity other runs share (tracekit "
                          "signer incidents suspend)")
    return errors


def _lint_agent(rule):
    """The errors of an ask rule's approval.agent: {mode, allow: {fields: {NAME: {type, min?, max?, enum?, pattern?}}},
    budget?: {count?, sum?: {field, max}, window, scope}, veto_s?}."""
    a, errors = rule["approval"]["agent"], []
    if not isinstance(a, dict) or not set(a) <= AGENT_KEYS:
        return [f"takes {sorted(AGENT_KEYS)}"]
    if a.get("mode") not in ("shadow", "enforce"):
        errors.append("mode must be shadow or enforce")
    if rule["approval"].get("passkey") == "required":
        errors.append("a passkey rule is answered by people only")
    if "from" in rule:
        errors.append("a `from: untrusted` rule is answered by people only")
    if "veto_s" in a and not _int(a["veto_s"], 1):
        errors.append("veto_s must be a positive integer (seconds)")
    fields = a.get("allow", {}).get("fields") if isinstance(a.get("allow"), dict) and set(a["allow"]) == {"fields"} \
        else None
    if not (isinstance(fields, dict) and fields):
        return errors + ["allow must be {fields: {NAME: {type, min?, max?, enum?, pattern?}}}, at least one field"]
    for name, b in fields.items():
        if not (isinstance(b, dict) and set(b) <= BOUND_KEYS and b.get("type") in BOUND_TYPES):
            errors.append(f"field {name}: takes type (integer|string|boolean), min, max, enum, pattern")
            continue
        typ = BOUND_TYPES[b["type"]]
        if any(k in b for k in ("min", "max")) and (typ is not int or not all(_int(b.get(k, 0), -2 ** 53)
                                                                            for k in ("min", "max"))):
            errors.append(f"field {name}: min and max are integers, on an integer field")
        if "enum" in b and not (isinstance(b["enum"], list) and b["enum"] and all(type(v) is typ for v in b["enum"])):
            errors.append(f"field {name}: enum lists values of its type")
        if "pattern" in b:
            try:
                if typ is not str or not isinstance(b["pattern"], str):
                    raise PolicyError("a pattern is a string, on a string field")
                _lint_pattern(b["pattern"])
            except PolicyError as e:
                errors.append(f"field {name}: pattern: {e}")
    budget = a.get("budget")
    if budget is not None:
        s = budget.get("sum") if isinstance(budget, dict) else None
        if not (isinstance(budget, dict) and set(budget) <= BUDGET_KEYS and ({"count", "sum"} & set(budget))
                and _int(budget.get("count", 1), 1) and budget.get("scope") in ("tenant", "requester")
                and _int(budget.get("window"), 1) and budget["window"] <= MAX_WINDOW_S
                and (s is None or isinstance(s, dict) and set(s) == {"field", "max"} and _int(s["max"], 1)
                     and fields.get(s["field"], {}).get("type") == "integer"
                     and _int(fields[s["field"]].get("min"), 0))):
            errors.append(f"budget must be {{count?, sum?: {{field (an integer field with min >= 0), max}}, window (seconds, at most "
                          f"{MAX_WINDOW_S}), scope: tenant|requester}}, with count or sum")
    return errors


def _unfiltered(pattern):
    """Whether a pattern has no prefilter (`literals`) though no string of one character or none matches it (a
    catch-all such as `^` or `.` needs none)."""
    try:
        if not isinstance(pattern, str) or literals(pattern) is not None:
            return False
        rx = re.compile(translate(pattern), re.ASCII)
    except (PolicyError, re.error):
        return False
    return not any(rx.search(chr(c)) for c in range(128)) and not rx.search("")


def warnings(pol):
    """What lint lets through but a person should know: a tool mapped to class unknown (what every unmapped tool is, so
    unknown_tools still decides it; a 1.1 policy may do it, so it isn't an error), a rule the prefilter can't skip
    (`_unfiltered`), an agent approver on a money-moving rule (class payment, or a tool the policy maps to payment)
    without executor t2 binds the approval, not what runs, an AI approver whose run bound leaves a label out, and an
    unless_cli entry whose program has no grammar table (missing, or never generated), whose commands then read as
    text."""
    from .grammar import PROGRAMS, program_of
    return [f"tool {t!r} maps to class 'unknown', which unknown_tools decides like any unmapped tool: map an "
            "application's own tool to class app (known, no class fields)"
            for t, c in pol.get("tools", {}).items() if c == "unknown"] + [
        f"{sec} rule {r['id']}: no literal of two or more characters is in every match, so the rule is searched on "
        "every call its class and tool reach; name the text it looks for (a command, a key name, a path part)"
        for sec in SECTIONS for r in pol.get(sec, []) if isinstance(r, dict) and _unfiltered(r.get("pattern"))] + [
        f"ask rule {i}: approval.agent on a payment tool without executor t2: the agent's approval binds the "
        "arguments the agent reported, not what its process runs; add executor: t2" for i in unbound_payments(pol)] + [
        f"approval_agent: run.clean leaves out {label}: a run that carries it still gets AI answers"
        for label in APPROVER_LABELS if isinstance(pol.get("approval_agent"), dict)
        and isinstance(pol["approval_agent"].get("run"), dict)
        and label not in (pol["approval_agent"]["run"].get("clean") or ())] + [
        f"{sec} rule {r['id']}: unless_cli {e['command']!r}: no grammar table for {program_of(e['command'])!r} "
        "(policy2/grammars), so its commands read as text"
        for sec in SECTIONS for r in pol.get(sec, []) if isinstance(r, dict) and isinstance(r.get("unless_cli"), list)
        for e in r["unless_cli"] if isinstance(e, dict) and isinstance(e.get("command"), str)
        and program_of(e["command"]) not in PROGRAMS]


def unbound_payments(pol):
    """The ids of the ask rules with approval.agent on a money-moving tool without executor t2 (a warning; on a laptop,
    where the agent approver is a uid, the signer refuses to start with one)."""
    return [r["id"] for r in pol.get("ask", []) if isinstance(r, dict) and isinstance(r.get("approval"), dict)
            and "agent" in r["approval"] and _money(r, pol) and r["approval"].get("executor") != "t2"]


def _file_sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build_cached(path, memo=None):
    """`build(path)`, remembering every file reached along the way by the exact path it was reached at (not its real
    path) and the SHA-256 of its bytes: a parent several packs share, reached the same way, is parsed and linted once
    instead of once per pack that reaches it. Keyed by the path as given, not `os.path.realpath`, because a file's own
    `extends:` resolves relative to the directory it was reached through (`build`'s own `_resolve` call): two symlinks
    to one shared file, reached from different directories, can each need a different parent for that file, and must
    not be conflated just because the file's bytes and real path are the same.

    `memo` is the cache for this call tree; recursive calls pass it along, and a fresh one is made when it is absent,
    so nothing survives past one top-level call here and there is nothing to reset: no module-level state exists for
    an agent-controlled process to see or outlast. A file checked on its own, via plain `build(path)`, is unaffected.

    The `extends:` loop check is unaffected: `build` still threads `seen` (by real path) through every resolution, so
    a real filesystem cycle is still caught regardless of which path reached it; this cache only decides when two
    reachings of a file may share one already-built result, never whether a loop exists."""
    memo = {} if memo is None else memo

    def _resolve(child_path, seen):
        key_path = os.path.normpath(child_path)
        try:
            digest = _file_sha256(child_path)
        except OSError:
            return build(child_path, seen, _resolve)
        key = (key_path, digest)
        hit = memo.get(key)
        if hit is None:
            hit = build(child_path, seen, _resolve)
            memo[key] = hit
        return hit

    return _resolve(path, ())
