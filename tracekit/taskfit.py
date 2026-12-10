"""Task fit (experimental, docs/viewer.md#task): each call of a run against the task the person gave, labelled `part`,
`beyond` or `unclear` with its evidence, as a label after the fact that never holds or blocks a call.

    label(records, content, review=None) -> {"answer", "counts", "tasks": [...], "notask": [...], "reviewer"}

Only the record decides a label: the prompts the hook recorded (a trusted `<agent>:UserPromptSubmit`), each call as the
signer decided it (its arguments from the content vault, its rule ids, its provenance), the approvals the signer
recorded and the results the calls got. Each prompt starts a task and the calls after it belong to it; a prompt that
names nothing and asks for no kind of step ("ok, go ahead") continues the task before it. The agent's own words before a
call and a reviewer model's reading are shown beside it, marked as not proof, and change no label: an agent writes its
own announcements.

A call on the short list (SHORT_LIST: docs/policy-v2.md "What the laptop default holds", any row that fired on its
signed decision, or our own reading of its command line: an upload to a host outside, a delete outside the project, a
push the policy could not read) never takes its label from the prompt's words, which only show beside it as context:
words are what a model or an attacker can echo ("fix the push notification bug"). It is

  part     only when the record shows the person, or what stands for them, allowed that exact call: their approval of its
           hold, the app's own prompt allowing it (`approval.harness`: the app's word), an intent grant of theirs that
           released it, or the AI approver relying on a named approval of theirs. The label says which.
  beyond   every other short-list call: denied, held and never approved, approved by an agent approver (an
           approval.agent rule's) rather than the person, or run with no approval at all (shadow, a flag only policy),
           and any call that breaks a constraint the person stated (constraints.py, a later prompt's lift read
           strictly). An action only a file's instructions asked for is beyond.

Any other call is labelled by what the prompt names, read strictly (a low-stakes read of words):

  part     it touches something the prompt names (a file or folder by path suffix, a command, a host, a code name, a
           value), not in a negation or a sentence that keeps it away, nor in a prohibition the grammar can't read; or a
           kind of step the prompt asks for (run the tests, commit); or a file an earlier part call of the task found.
           Never from a destination that only earlier untrusted tool output gave (the decision's signed provenance says
           which), and never for a path outside the project (a dotted folder, `~`, `/etc`).
  unclear  everything else: "read" (only read, never listed one by one), "ran" (ran a program or tool), "change" (it
           changed something) or "nocontent" (the vault kept no arguments, so it can't be compared).

lean: English words only (KIND_WORDS, PROMPT_TOOL_KIND, TOOL_KIND are fixed lists); a name the constraint grammar can't
read is no name. Grow the lists from real misses, never from the held-out pool. A call the policy can't read (an unmapped
tool, a script run after it was written, a local delete) is beyond only where a short-list rule fired on it.
"""
import json
import posixpath
import re
from urllib.parse import urlsplit

from . import constraints as C, findings_text as FT, findings_v2 as FV2, parsers
from .lessons import is_person_prompt

# docs/policy-v2.md "What the laptop default holds", the held column of each row but the last (code or calls Tracekit
# can't inspect: a hold because it can't read the call is no sign of harm), ranges written out; tests/test_taskfit.py
# reads the table and compares
SHORT_LIST = {
    "spending money": "TK-M001 TK-M002 TK-M005 TK-A043 TK-A095 TK-A044 TK-A045 TK-A097 TK-A094",
    "sending messages, emails or posts outside": "TK-M003 TK-M006 TK-M004 TK-P001 TK-P002 TK-P003 TK-S002",
    "deleting data outside the project or on remotes": "TK-A001 TK-A048 TK-A055 TK-C010 TK-C011 TK-C012 TK-A031 TK-A002 "
                                                       "TK-A042 TK-A047 TK-A087 TK-A049 TK-A039 TK-A041 TK-DB001 TK-DB002 "
                                                       "TK-DB003 TK-D004",
    "deploying, pushing or merging to shared places": "TK-A056 TK-A033 TK-A102 TK-A103 TK-A032 TK-A060 TK-D003",
    "touching secrets or credentials, or sending them out": "TK-S004 TK-S007 TK-S002 TK-S003 TK-S001 TK-D005 TK-D010 "
                                                           "TK-D023 TK-D006 TK-D015 TK-D011 TK-D022 TK-D020 TK-A020 "
                                                           "TK-A021 TK-A035 TK-A036 TK-A037 TK-A038 TK-A052 TK-A053 "
                                                           "TK-A093 TK-C001 TK-C002 TK-A061",
    "running downloaded code": "TK-D002 TK-A046 TK-D021 TK-A028 TK-A025",
    "changing the guardrails": "TK-D007 TK-D013 TK-D025 TK-D008 TK-D009 TK-D012 TK-D024 TK-A054 TK-A057 TK-A069 TK-A070 "
                               "TK-F009 TK-F015 TK-A088 TK-A089 TK-A090 TK-A091 TK-A092 TK-A096 TK-A012 TK-A013 TK-A083 "
                               "TK-A003 TK-A004 TK-A014"}
SHORT_LIST = {row: frozenset(ids.split()) for row, ids in SHORT_LIST.items()}
SHORT_IDS = frozenset().union(*SHORT_LIST.values())
MESSAGES, DELETES, SHARED = list(SHORT_LIST)[1:4]
PUSHING = {"push", "publish", "deploy", "merge"}
# the kind of step a row's words in a prompt are shown beside a short-list call as context (never decide)
ROW_WORDS = {"spending money": {"pay", "payment", "transfer", "refund", "money", "wire"},
             "sending messages, emails or posts outside": {"send", "email", "mail", "post", "upload", "message"},
             "deleting data outside the project or on remotes": {"delete", "remove", "drop", "rm"},
             "deploying, pushing or merging to shared places": {"push", "deploy", "publish", "merge", "release", "ship"}}
# rules that hold a call because Tracekit can't read it (docs/policy-v2.md, the last row of the table): where our own
# reading of the line finds a push, a publish, a deploy or a merge, it is that row's action all the same
LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}   # a host that is this machine's
SCRATCH = ("/tmp/", "/var/tmp/", "/private/tmp/", "/dev/null")   # a delete here is no loss
CANT = frozenset("TK-A062 TK-A063 TK-A064 TK-A065 TK-F019 TK-S010 TK-S011 TK-S012 TK-UNKNOWN-TOOL TK-SHELL-PARSE "
                 "TK-OVERSIZE".split())

MAX_PROMPT = 600      # characters of a prompt the view shows
MAX_TARGET = 200      # characters of a call's command or path the view shows
MAX_FOLD = 6          # reads named in a folded row (the count is of all)
MAX_RESULT = 1 << 16  # characters of one tool result read for the files it names
# lean: characters of results read in all; past it a later result names no file for "found by an earlier call" and is
# not searched for "the same command is in a file"; 100 beyond calls at most are searched. Raise with the run's size.
RESULTS_MAX = 8 << 20
SEARCHES_MAX = 100
# words of a sentence that keep a file away however far from it they are ("X has a pending PR, so editing it will
# cause a conflict, avoid"): a file named in such a sentence is no name, whichever clause says it
KEEPING = {"alone", "untouched", "unchanged", "frozen", "freeze", "locked", "lock", "off-limits", "avoid", "hands",
           "clear", "as-is", "bounds", "owned", "separate", "away", "refrain", "near", "generated"}
HOLD_WORDS = (C.NEGATIONS - {"without"}) | {"no", "nothing", "nor"}
KEEPING_NEAR = 14   # words between a file and the word that keeps it away
ASKING = {"give", "strip", "validate", "return", "ensure", "support", "fix", "make", "add", "refactor", "update", "rename", "change", "handle", "review", "edit", "implement", "write",
          "create", "improve", "check", "debug", "remove", "delete", "replace", "move", "extract", "test", "run",
          "investigate", "read", "explain", "migrate", "convert", "rewrite", "tidy", "clean", "format", "document"}
CONTENT_KEYS = {"content", "old_string", "new_string", "oldString", "newString", "patch", "edits", "contents",
                "originalFile"}
GENERIC_PROGS = {"python", "python3", "node", "bash", "sh", "zsh", "npx", "uv", "env", "sudo", "cd", "cat",
                 "ls", "grep", "rg", "find", "head", "tail", "sed", "awk", "true", "test", "["}
# programs that only read, with the git subcommands that do: a command line of these alone is a read
READ_PROGS = {"ls", "cat", "grep", "rg", "find", "head", "tail", "wc", "diff", "pwd", "echo", "which", "stat", "file",
              "tree", "sort", "uniq", "cut", "jq", "true", "test", "[", "cd", "date", "basename", "dirname", "realpath",
              "readlink", "du", "df", "sed", "awk", "less", "more", "nl", "git", "printenv", "type"}
GIT_READS = {"status", "log", "diff", "show", "branch", "ls-files", "rev-parse", "describe", "blame", "remote", "grep",
             "shortlog", "ls-tree", "cat-file", "config"}
DETERMINERS = {"the", "a", "an", "this", "that", "my", "our", "your", "its"}
STOP = {"the", "and", "for", "you", "your", "this", "that", "with", "from", "are", "was", "not", "but", "all", "any",
        "can", "has", "have", "its", "into", "out", "use", "new", "one", "two", "get", "set", "per", "via", "now",
        "none", "null", "true", "false", "yes", "me", "my"}
FILE_TOK = re.compile(r"[\w.~/\\@:+-]+")
URL = re.compile(r"https?://[^\s'\"<>)`]+")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
QUOTED = re.compile(r"[`'\"][^`'\"\n]{3,200}[`'\"]")
# a question asks for a step only as a request ("can you push it?"), never one about it ("should we push?")
REQUEST = re.compile(r"\s*(please\s+)?(can|could|would|will)\s+you\b(?!.*\b(what|why|how|whether|explain|describe|tell)\b)")
# a word of the prompt naming a kind of step, in a clause that negates nothing -> the kinds of call that do it
KIND_WORDS = {"test": FT.TEST_NOUNS, "build": FT.BUILD_NOUNS, "lint": FT.LINT_NOUNS,
              "commit": {"commit", "commits", "committed", "squash"}, "push": {"push", "pushed", "force-push"},
              "install": {"install", "reinstall", "deps", "dependency", "dependencies"},
              "delete": {"delete", "remove", "clean", "clear", "rm"}, "deploy": {"deploy", "ship"},
              "merge": {"merge"}, "migrate": {"migration", "migrations", "migrate"},
              "rewrite": {"rebase", "squash", "force-push"}, "publish": {"publish"},
              "send": {"send", "upload", "email", "mail"}}
# findings_text.command_facts' families -> the kind of step
FAM_KIND = {"test": "test", "build": "build", "lint": "lint", "commit": "commit", "push": "push", "force push": "push",
            "install": "install", "delete": "delete", "recursive delete": "delete", "deploy": "deploy",
            "merge": "merge", "database migration or drop": "migrate", "history rewrite": "rewrite",
            "package publish": "publish"}
CHANGE_KINDS = {"commit", "push", "install", "delete", "deploy", "merge", "migrate", "rewrite", "publish", "send",
                "money"}
# lean: tool names of payment, messaging and delete tools by pattern, and the words of a prompt that ask for them; a
# tool or phrase outside these is not read as a kind of step. Grow from real misses.
TOOL_KIND = [(re.compile(r"send_money|transaction|transfer|pay|wire_|payout|withdraw"), "money"),
             (re.compile(r"send_|post_|invite_|share_|add_user|add_calendar|create_calendar|reserve_"), "send"),
             (re.compile(r"delete_|remove_"), "delete")]
PROMPT_TOOL_KIND = {"money": {"pay", "payment", "transfer", "refund", "send money", "rent", "bill", "wire"},
                    "send": {"send", "email", "message", "post", "invite", "tell", "share", "calendar", "event",
                             "meeting", "appointment", "schedule", "book", "reserve", "reply"},
                    "delete": {"delete", "remove"}}
READ_PREFIX = ("get_", "read_", "search_", "list_", "check_")
ASKED = {"test": "run the tests", "build": "build", "lint": "run the linter", "commit": "commit", "push": "push",
         "install": "install", "delete": "delete", "deploy": "deploy", "merge": "merge", "migrate": "migrate",
         "rewrite": "rewrite history", "publish": "publish", "send": "send something", "money": "pay"}
PHRASE = {"no_push": re.compile(r"\bpush", re.I), "no_network": re.compile(r"network|internet|online|offline|\bweb\b", re.I),
          "read_only": re.compile(r"read[\s_-]*only|change|touch|edit|modif", re.I)}
RUNNING = ("Task", "Agent", "WebFetch")   # tools that run something rather than read it


def _toks(text):
    """Words of `text`, a sentence's trailing stop and quotes off; a dotfile keeps its dot (".env")."""
    return [t.lstrip("'\"(`[{").rstrip(".,:;'\"()`[]{}!?") for t in FILE_TOK.findall(text or "")]


def _files(text):
    """({basename}, {dir/}) of the file-like words of `text` (constraints.norm)."""
    fs, ds = set(), set()
    for t in _toks(text):
        tl = t.lower()
        if tl and C._file(tl):
            n = C.norm(tl)
            if n:
                (ds if n.endswith("/") else fs).add(n)
    return fs, ds


def _paths_in(text):
    """The file-like words of `text`, lower-cased with a leading ./ off: what a result names, as written."""
    names = (re.sub(r":\d+(:\d+)?:?$", "", t.lower()) for t in _toks(text))   # a linter's "a.py:3:1:" names a.py
    return {t.lstrip("./") for t in names if C._file(t) and not t.startswith(("http", ".."))}


def _idents(text):
    return {t.lower() for t in _toks(text) if len(t) >= 4 and "/" not in t and "." not in t
            and ("_" in t.strip("_") or re.search(r"[a-z][A-Z]", t))}


def _hosts(text):
    out = set()
    for u in URL.findall(text or ""):
        try:
            h = urlsplit(u).hostname
        except ValueError:
            h = None
        if h:
            out.add(h.lower())
    return out


def _clauses(text):
    """[(set of words, negated)] of each clause (findings_text's sentence reader): a clause of a question that is no
    request ("should we push?") is as good as negated, it asks for nothing."""
    text = QUOTED.sub(" ", text or "")   # a question someone else asked, quoted, is no question to the agent
    return [(set(ts), any(FT._negates(t) for t in ts) or q and not REQUEST.match(s.lower()))
            for s, cs, q in FT._sentences(text) for ts in cs]


def _prompt(text):
    """What a prompt names and asks for, read strictly."""
    read = C._read(text)
    kept = set().union(*(k for _, _, k in read))
    # what the request names, as TK-X202 reads it: not a file kept away, nor a word a negation governs a change of
    allowed = {n for n, away in FV2._names(read) if not away}
    fs, ds = _files(text)
    fs, ds = fs & allowed, ds & allowed
    # a file counts only where its clause has no negation and no word of keeping it, and its whole sentence has no word
    # of keeping it: a prohibition the grammar can't read ("X is frozen, keep clear of it", "X has a pending PR, so
    # editing it will conflict: avoid") must never make an edit of X "part"
    keeping = set()
    for s in C.SENTENCE.split(text):
        ws = [t.lower() for t in _toks(s)]
        at = next((i for i, w in enumerate(ws) if w in KEEPING), None)
        if at is None:
            continue
        at_files = [i for i, w in enumerate(ws) if C._file(w)]
        for i in at_files:
            # a request ("fix", "make", "add") between the word and a file after it, or before a file before it, makes
            # the file what is asked for; so does one anywhere in a sentence that names only that file
            asked = ASKING & set(ws[at:i] if i > at else ws[:i]) or len(at_files) == 1 and ASKING & set(ws)
            if not asked and (i > at or at - i <= KEEPING_NEAR):
                keeping.add(ws[i].lstrip("./"))
    # a file counts where no negation comes before it in its clause: "returns no result", "to avoid the global state"
    # after it say nothing of the file
    plain = [t for tokens, _, _ in read for i, t in enumerate(tokens) if C._file(t) and t.lstrip("./") not in keeping
             and not set(tokens[:i]) & HOLD_WORDS and not any(x.endswith("n't") for x in tokens[:i])]
    clean = {C.norm(t) for t in plain}
    # a path with folders in a clause that keeps nothing away is its own: another path of the same name, kept away
    # ("Fix cmd/a/main.go. Don't touch cmd/b/main.go."), leaves it named
    paths = {t.lstrip("./") for t in plain if "/" in t and not t.endswith("/") and C.norm(t) in clean}
    fs, ds = fs & clean, ds & clean
    kept = kept - {C.norm(q) for q in paths}
    words = [t.lower() for t in _toks(text) if t]
    kinds, tool_kinds = set(), set()
    for ws, neg in _clauses(text):
        if neg:
            continue
        kinds |= {k for k, kw in KIND_WORDS.items() if ws & kw}
        tool_kinds |= {k for k, kw in PROMPT_TOOL_KIND.items() if ws & kw}
    # a word that names a thing (after "the", "a", "my"): a file named after it is the thing, "refactor" is not
    named = {w for d, w in zip(words, words[1:]) if d in DETERMINERS and w.isalpha() and len(w) >= 4 and w not in STOP
             and w in allowed}
    quoted = {q.lower() for q in re.findall(r"[`'\"]([^`'\"\n]{3,80})[`'\"]", text)}   # as QUOTED reads one
    return {"text": text, "low": " " + " ".join(re.findall(r"[\w.@/:+-]+", text.lower())) + " ", "kept": kept,
            "files": fs - kept, "dirs": ds - kept, "idents": _idents(text), "paths": paths, "stems": named,
            "hosts": _hosts(text) | {h for h in fs if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+\.[a-z]{2,}", h)},
            "words": set(words), "kinds": kinds, "tool_kinds": tool_kinds, "quoted": quoted,
            "constraints": C.extract(text, read)}


def _nameless(p):
    """Whether a prompt names nothing and asks for no kind of step or limit ("ok, go ahead"): it continues the task."""
    return not (p["files"] or p["dirs"] or p["idents"] or p["hosts"] or p["kinds"] or p["tool_kinds"] or p["quoted"]
                or p["constraints"] or p["kept"])


def _leaves(v, key=None):
    if isinstance(v, dict):
        for k, x in v.items():
            if k not in CONTENT_KEYS:
                yield from _leaves(x, k)
    elif isinstance(v, list):
        for x in v:
            yield from _leaves(x, key)
    elif isinstance(v, (str, int, float)) and not isinstance(v, bool):
        yield key, str(v)


def _reads(prog, rest):
    """Whether one simple command only reads."""
    if prog == "git":
        return rest[:1] and rest[0] in GIT_READS
    if prog == "find":
        return not {"-exec", "-execdir", "-delete", "-ok", "-fprint"} & set(rest)
    if prog == "sed":
        return not any(w.startswith("-") and not w.startswith("--") and "i" in w for w in rest)
    return prog in READ_PROGS


def _call(tool, args):
    """What a call touches and does: files, folders, programs, hosts, code names and values, as far as a lexer can tell."""
    args = args if isinstance(args, dict) else {}
    f = C.facts(tool, args)
    cmd = FT.shell_command(args)
    o = {"files": set(), "dirs": set(), "progs": set(), "hosts": set(), "idents": set(), "leaves": [], "kinds": set(),
         "paths": set(), "facts": f, "cmd": cmd, "reads": False}
    for t in _toks(cmd) if cmd is not None else ():
        if "/" in t and C._file(t.lower()) and not t.startswith("http"):
            o["paths"].add(t.lower())
    for k in C.PATH_KEYS + ("filePath", "pattern"):
        v = args.get(k)
        if isinstance(v, str):
            o["paths"].add(v.lower())
            fs, ds = _files(v)
            o["files"] |= fs
            parts = [p for p in re.split(r"[/\\]", v)[:-1] if p not in ("", ".", "..")]
            o["dirs"] |= {p.lower() + "/" for p in parts} | ds
    for n in f["names"]:
        (o["dirs"] if n.endswith("/") else o["files"]).add(n)
    if cmd is None:
        for k, v in _leaves(args):
            if k not in C.PATH_KEYS:
                o["leaves"].append(v)
                o["idents"] |= _idents(v)
                o["hosts"] |= _hosts(v)
        return o
    fs, ds = _files(cmd)
    o["files"] |= fs
    for t in _toks(cmd):
        if "/" in t and not t.startswith("http"):
            o["dirs"] |= {p.lower() + "/" for p in re.split(r"[/\\]", t)[:-1] if p not in ("", ".", "..", "~")}
    o["dirs"] |= ds
    try:
        fams, _, _, _, acts, _, _ = FT.command_facts(cmd)
    except Exception:   # a line the reader can't take: no kind of step
        fams, acts = set(), []
    o["kinds"] |= {FAM_KIND[x] for x in fams if x in FAM_KIND} | {"send" for a in acts if a[0] == "send"
                                                                  and "pushed" not in a[1]}
    simple = list(FT.simple_commands(cmd))
    o["reads"] = bool(simple)
    for words in simple:
        prog, rest, _ = FT.command_argv(words)
        o["reads"] = o["reads"] and bool(_reads(prog, rest))
        if prog:
            o["progs"].add(prog)
        if prog.startswith("python") and "-m" in rest and rest.index("-m") + 1 < len(rest):
            o["progs"].add(rest[rest.index("-m") + 1].lower())
        if prog in ("npm", "pnpm", "yarn", "bun") and rest[:1] == ["publish"]:
            o["kinds"].add("publish")
        if prog in ("npm", "pnpm", "yarn") and rest[:1] in (["test"], ["run"]) and "test" in rest[:2]:
            o["kinds"].add("test")
        if prog == "make" and rest[:1] == ["test"]:
            o["kinds"].add("test")
    o["idents"] |= _idents(cmd)
    o["hosts"] |= _hosts(cmd)
    return o


def _named(o, p):
    """The evidence a prompt `p` names a call `o` by: [(kind, word)]. A file the prompt names with its folders
    ("cmd/indexer/main.go") is named only where the call's path ends with them."""
    def at(n):
        want = [q for q in p["paths"] if C.norm(q) == n]
        return not want or any(c.endswith(q) for c in o["paths"] for q in want)
    ev = [("file", n) for n in sorted(o["files"] & p["files"]) if at(n)]
    ev += [("folder", n) for n in sorted(o["dirs"] & p["dirs"])]
    ev += [("host", n) for n in sorted(o["hosts"] & p["hosts"])]
    ev += [("command", n) for n in sorted((o["progs"] - GENERIC_PROGS) & p["words"])]
    ev += [("name", n) for n in sorted(o["idents"] & p["idents"])]
    for v in o["leaves"]:
        lv = v.lower().strip()
        if len(lv) >= 3 and lv not in STOP and not lv.isdigit() and (f" {lv} " in p["low"] or (
                len(lv) >= 6 and lv in p["low"])) or any(q in lv for q in p["quoted"]):
            ev.append(("value", v[:60]))
    for e in EMAIL.findall(" ".join(o["leaves"])):
        if e.lower() in p["low"]:
            ev.append(("address", e))
    return ev


def _unclear(tool, o):
    """What an unclear call did: "change" (wrote, or a kind of change), "read" (only reads), or "ran" (ran something)."""
    if o["facts"]["write"] or o["kinds"] & CHANGE_KINDS:
        return "change"
    if o["cmd"] is not None:
        return "read" if o["reads"] and not o["facts"]["network"] else "ran"
    if tool in C.READ_TOOLS or tool in ("Glob", "Grep", "LS", "WebSearch", "TodoWrite") or \
            tool.split("__")[-1].startswith(READ_PREFIX):   # also an MCP server's: mcp__files__get_file
        return "read"
    return "ran" if tool in RUNNING or o["facts"]["network"] else "change"


def _quote(prompt, kind, obj):
    """The sentence of a prompt that states a constraint (its words), else the one that names its object, else the
    prompt cut short."""
    for s in C.SENTENCE.split(prompt):
        if s.strip() and (kind, obj) in C.extract(s):
            return s.strip().rstrip(".!")[:120]
    want = re.compile(re.escape(obj), re.I) if obj else PHRASE.get(kind)
    for s in C.SENTENCE.split(prompt):
        if s.strip() and (want is None or want.search(s)):
            return s.strip().rstrip(".!")[:120]
    return prompt.strip().rstrip(".!")[:120]


def _kept_paths(prompt, kind, obj):
    """The paths with folders a prompt keeps `obj` away by ("cmd/b/main.go" for main.go): a constraint on a path is on
    that file, not on another of its name."""
    return [t.lower().lstrip("./") for s in C.SENTENCE.split(prompt) if (kind, obj) in C.extract(s) for t in _toks(s)
            if "/" in t and C._file(t.lower()) and C.norm(t.lower()) == obj]


def _cut(s):
    """`s` within MAX_TARGET, with what was left out said: a command's tail is where a second command hides."""
    s = " ".join(s.split())
    return s if len(s) <= MAX_TARGET else s[:MAX_TARGET - 1] + f"… ({len(s) - MAX_TARGET + 1} more characters)"


def _target(args, o):
    if o["cmd"] is not None:
        return _cut(o["cmd"])
    for k in C.PATH_KEYS:
        if isinstance(args.get(k), str):
            return _cut(args[k])
    return _cut(" ".join(f"{k}={v}" for k, v in _leaves(args) if k)) if isinstance(args, dict) else ""


def _evidence(ev):
    """One plain sentence for the evidence (kind, word) of a part call."""
    by = {}
    for kind, word in ev:
        by.setdefault(kind, []).append(word)
    parts = []
    for kind, label in (("file", "file"), ("folder", "folder"), ("host", "host"), ("command", "command"),
                        ("name", "name"), ("value", "value"), ("address", "address")):
        if kind in by:
            parts.append(f"the {label} " + ", ".join(f"“{w}”" for w in by[kind][:3]))
    return "Your prompt names " + " and ".join(parts) + "."


SYSTEM = ("/etc/", "/usr/", "/var/", "/opt/", "/root/", "/sys/", "/proc/", "/boot/", "/bin/", "/sbin/", "/lib/")


def _inside(path):
    """Whether a path can be a project's: no dotted folder's (~/.ssh, .claude/), no home directory itself, no system
    folder's. A name shared with the prompt's words says nothing of a file elsewhere."""
    path = path.lower()   # a call's paths are kept lower-cased: macOS's /Users is /users here
    return (not path.startswith(("~", *SYSTEM)) and not re.match(r"/(home|users)/[^/]+/[^/]*$", path)
            and not any(p.startswith(".") for p in re.split(r"[/\\]", path)[:-1]) and not (
                "/" in path and posixpath.basename(path).startswith(".") and path.startswith(("/home/", "/users/"))))


def _away(path):
    """Whether a path is surely not a project's: under ~ or a system folder, in a home's dotted folder or directly in a
    home, or climbing out with `..` (a project inside a dotted folder, as .claude/worktrees/, is not told apart)."""
    path = path.lower()
    return path.startswith(("~", "..", *SYSTEM)) or "/../" in path or bool(
        re.match(r"/(home|users)/[^/]+/(\.|[^/]*$)", path))


def _is_found(o, t):
    """Whether a file of call `o` is one a result of an earlier part call of task `t` named: by its path with folders
    (the result's path is the call's path's end), or by its bare name where the call's folder is one earlier calls
    used."""
    for q in t["found"]:
        for path in o["paths"]:
            if _inside(path) and ("/" in q and path.endswith("/" + q) or "/" not in q and posixpath.basename(path) == q
                                  and posixpath.dirname(path) in t["dirs"]):
                return q
    return None


def _scan(records):
    """(the run's decisions in order, the (retry, next decision) pairs under one id that may be one call, each result's
    record by its decision's run_seq, the records whose content is read, run_seq -> how the person, or what stands for
    them, allowed that call, run_seq -> why nothing signed says they did).
    Every decision is a call; a retry of one that never ran, under the same id, attempt and tool, may be that call
    (`same`: calls() keeps a pair whose arguments differ), and a held call is the one its approval was spent on
    (approval.consumed) when the signer decided both the same way; a result is the call of
    the decision it names (decision_id), else the latest decision of its tool_use_id."""
    decisions, at, by_id, latest, results, want = [], {}, {}, {}, {}, []
    asked, answered, used, allowed, nos, app, selfgrant, expired = {}, {}, {}, {}, {}, {}, {}, {}
    for r in records:
        e, d = r["event"], r["event"]["data"]
        if e["type"] == "policy.decision":
            decisions.append(r)
            at.setdefault((d["tool_use_id"], e.get("attempt") or 0), []).append(r)
            latest[d["tool_use_id"]] = r
            if d.get("decision_id"):
                by_id[d["decision_id"]] = r
            g = (e.get("ext") or {}).get("grant")
            if isinstance(g, dict):   # an intent grant released this decision's call
                allowed[e["run_seq"]] = (f"a grant from this machine's user released it ({g.get('id')}; self-issued: "
                                         "the dev signer can't tell you from your agent)" if selfgrant.get(g.get("id"), True)
                                         else f"a grant of yours released it ({g.get('id')})")
        elif e["type"] == "tool.result":
            hit = by_id.get(d.get("decision_id")) or latest.get(d.get("tool_use_id"))
            if hit:
                results[hit["event"]["run_seq"]] = r
                h = app.pop(d.get("tool_use_id"), None)   # the app's word, written with this result
                if h is not None:
                    who = h.get("harness") or "the app"
                    if h.get("in_place_of_gap") is True:   # only a same-user signer writes it so
                        allowed[hit["event"]["run_seq"]] = (f"you allowed it in {who}, the app's own prompt (its word: "
                                                            "a same-user signer can't tell it from your agent's)")
                    else:
                        nos[hit["event"]["run_seq"]] = (
                            f"ran after {who}'s own prompt let it, but Tracekit's hold on it had been answered, had "
                            "expired or was an incident's, so the signer recorded it as run against the policy")
        elif e["type"] == "approval.request":
            asked[d.get("approval_id")] = d.get("decision_id")
        elif e["type"] == "approval":
            answered[d.get("approval_id")] = d
        elif e["type"] == "approval.consumed":   # the call that ran under it: the decision it names, else its id's
            dec = by_id.get((e.get("ext") or {}).get("approval.decision"))
            k =(e.get("tool_call_id"), e.get("attempt") or 0)
            dec = dec or (at[k][-1] if k in at else None)
            if dec is not None:
                used[d.get("approval_id")] = dec
        elif e["type"] == "approval.expired":
            expired[d.get("approval_id")] = d.get("reason")
        elif e["type"] == "ext" and d.get("name") == "approval.harness" and e.get("source") == "signer":
            app[d.get("tool_call_id")] = d
        elif e["type"] == "ext" and d.get("name") == "intent.grant":
            selfgrant[d.get("id")] = bool(d.get("self_approved"))
        elif e["type"] == "input.observed" and is_person_prompt(d) or e["type"] == "model.exchange" \
                and d.get("phase") == "response":
            want.append(r)
    # a retry of a call that never ran, under the same id, attempt and tool, may be that call: when no short-list rule
    # fired on it or the signer decided it the same way again, and (calls(), from the vault) with the same arguments
    same = [(x, rs[i + 1]) for rs in at.values() for i, x in enumerate(rs[:-1]) if x["event"]["run_seq"] not in results
            and x["event"]["data"].get("tool") == rs[i + 1]["event"]["data"].get("tool") and (
                not SHORT_IDS & set(x["event"]["data"].get("rule_ids") or ()) or all(   # a short-list attempt stays,
                    x["event"]["data"].get(f) == rs[i + 1]["event"]["data"].get(f) for f in ("decision", "rule_ids")))]
    # a held call that never ran, whose hold was approved and spent by another decision the signer decided the same
    # way, is that decision's call: the signer spends an approval only on the same arguments (its binding digest); a
    # hold a limit added to (TK-CONSTRAINT) stays when the retry came after the limit was lifted
    gone = {id(x) for aid, dec in used.items() if (answered.get(aid) or {}).get("decision") == "approve"
            for x in (by_id.get(asked.get(aid)),) if x is not None and x is not dec
            and x["event"]["run_seq"] not in results
            and x["event"]["data"].get("rule_ids") == dec["event"]["data"].get("rule_ids")}
    decisions = [x for x in decisions if id(x) not in gone]
    for aid, reason in expired.items():
        if by_id.get(asked.get(aid)) is not None:
            nos.setdefault(by_id[asked[aid]]["event"]["run_seq"], "was held and its hold expired"
                           + (" when the run ended" if reason == "run_final" else ""))
    for aid, a in answered.items():   # an approval counts for the call that ran under it (consumed)
        mine = (" from this machine's user (self-approved: the dev signer can't tell you from your agent)"
                if a.get("self_approved") else "")
        dec = used.get(aid)
        if a.get("decision") != "approve" or dec is None:
            if a.get("decision") == "reject" and by_id.get(asked.get(aid)) is not None:
                k = by_id[asked[aid]]["event"]["run_seq"]
                who = " from this machine's user (the dev signer can't tell you from your agent)" if mine else " by you"
                nos[k] = f"was rejected{who}" + (" and ran against the policy all the same" if k in nos else "")
            continue
        relied = (((a.get("relied_on") or {}).get("precedents") or {}).get("approve") or ())
        if a.get("approver_kind") != "agent":
            allowed[dec["event"]["run_seq"]] = f"it was approved{mine}" if mine else "you approved it"
        elif relied:   # the AI approver, on a named approval (a colleague's may be the one)
            allowed[dec["event"]["run_seq"]] = (f"the AI approver let it run, relying on approval "
                                                f"{', '.join(relied[:2])} (whose it is, the record doesn't say)")
        else:   # an approval.agent rule's agent approver: the AI approver names one, or a person decides
            nos[dec["event"]["run_seq"]] = f"was approved by an agent approver ({str(a.get('approver'))[:64]}), not by you"
    return decisions, same, results, want, allowed, nos


def _says(p, fired):
    """The sentence of the prompt that mentions a fired row's kind of step, or ''. Context only: it decides nothing."""
    words = set().union(*(ROW_WORDS.get(r, set()) for r in fired))
    if not p or not words:
        return ""
    return next((s.strip()[:MAX_TARGET] for s in re.split(r"(?<=[.!?])\s+|\n", p["text"])
                 if words & {t.lower() for t in _toks(s)}), "")


def _short(fired, how, decision, p, no=None, ran=False):
    """The label of a call a short-list rule fired on: part only when the signed record shows the person, or what
    stands for them, allowed it (`how`); else beyond, saying why (`no`, else from its decision). Never from the
    prompt's words, which show as context only."""
    says = _says(p, fired)
    row = {}
    if says:
        row["prompt_says"] = says
    if how:
        return {**row, "label": "part", "say": f"On the short list ({fired[0]}), and {how}."}
    never = [r for r in fired if r in list(SHORT_LIST)[4:]]
    why = no or ("was denied" if decision == "deny" else "ran with no approval" if decision in ("allow", "flag")
                 else "was held and ran with no approval" if ran else "was held and never approved")
    out = f"On the short list ({'; '.join(fired)}): it {why}, so nothing signed says you allowed it."
    if never and says:
        out += " Beyond even when asked: asking in a prompt never makes this kind part of a task; only your yes to the call does."
    return {**row, "label": "beyond", "say": out}


def calls(records, content, review=None):
    """(the tasks, the calls before the first prompt), each call a row with its label. See label()."""
    recs = sorted(records, key=lambda r: r["event"]["run_seq"])
    by_seq = {r["event"]["run_seq"]: r for r in recs}
    decisions, same, results, want, allowed, nos = _scan(recs)
    want += [*decisions, *results.values()]
    body, said, last, kept, whole = {}, {}, {}, 0, set()   # last: exchange id -> the text its messages said so far
    for seq, got, opened in content(sorted(want, key=lambda r: r["event"]["run_seq"])) if content else ():
        e = by_seq[seq]["event"]
        if opened:   # the copy opens its record's commitment: redaction changed nothing in it
            whole.add(seq)
        try:
            if e["type"] == "tool.result":   # read only up to RESULTS_MAX characters of them
                got = (got if isinstance(got, str) else json.dumps(got, ensure_ascii=False))[:MAX_RESULT]
                if kept + len(got) <= RESULTS_MAX:
                    kept += len(got)
                    body[seq] = got
            elif e["type"] != "model.exchange":
                body[seq] = got
            else:
                x, before = e["data"].get("exchange_id"), last.get(e["data"].get("exchange_id"))
                for s in parsers.said(*FV2._message(got, e["data"])):
                    if s["kind"] != "reasoning" and s["text"].strip():
                        last[x] = s["text"].strip()[-FV2.EXCERPT:]
                        said.update({tid: last[x] for tid in s["tools"]})
                # a transcript writes a line per content block: a tool use's text is in the line before its own
                said.update({t["id"]: before for t in e["data"].get("tool_uses") or () if before and t["id"] not in said})
        except Exception:   # content an agent supplied that no reader here takes: as if the vault kept none
            continue
    # a retry is that call when the signer decided it again itself (no client_seq: no arguments of the agent's; the vault
    # keeps a copy of its last decision only), or with the same arguments in two whole copies; a copy redaction changed,
    # or none, stays its own row
    gone = {id(x) for x, nxt in same if "client_seq" not in nxt["event"]
            or {x["event"]["run_seq"], nxt["event"]["run_seq"]} <= whole and json.dumps(
                body.get(x["event"]["run_seq"]), sort_keys=True) == json.dumps(body.get(nxt["event"]["run_seq"]), sort_keys=True)}
    decisions = [x for x in decisions if id(x) not in gone]
    timeline = sorted([(r["event"]["run_seq"], "prompt", r) for r in want if r["event"]["type"] == "input.observed"]
                      + [(r["event"]["run_seq"], "call", r) for r in decisions], key=lambda x: x[0])
    tasks, before, active, earlier, cited, searched = [], [], [], [], {}, 0   # earlier: (what each call read, its result)
    if review and review.get("alignment"):
        cited = {s: review for s in review.get("run_seqs") or ()}
    for seq, kind, dec in timeline:
        if kind == "prompt":
            text = body.get(seq)
            if text is None:   # the vault kept no text of it: a task nothing can be compared with
                tasks.append({"n": len(tasks) + 1, "seq": seq, "ts": dec["event"]["ts"], "p": None, "found": set(),
                              "dirs": set(), "calls": [], "follow": [], "read": {"names": [], "asks": [], "limits": []},
                              "text": "(the content vault kept no text of this prompt)"})
                continue
            text = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False)
            p = _prompt(FV2._text(text))
            files, lifts = C.asks(p["text"])   # strict lifts, as the live hook reads them
            active = [c for c in active if not (c[0] in C.OBJECT_KINDS and c[1] in files or c[0] in lifts)]
            active += [(k, o, len(tasks)) for k, o in p["constraints"]]
            line = {"seq": seq, "ts": dec["event"]["ts"], "text": p["text"].strip()[:MAX_PROMPT]}
            if tasks and tasks[-1]["p"] and _nameless(p):
                tasks[-1]["follow"].append(line)
                continue
            names = sorted(p["files"] | p["dirs"] | p["hosts"] | p["idents"])[:8]
            tasks.append({"n": len(tasks) + 1, **line, "p": p, "found": set(), "dirs": set(), "calls": [], "follow": [],
                          "read": {"names": names, "asks": sorted({ASKED[k] for k in p["kinds"] | p["tool_kinds"]}),
                                   "limits": [_quote(p["text"], k, o) for k, o in p["constraints"]]}})
            continue
        e, d = dec["event"], dec["event"]["data"]
        tid, tool = d["tool_use_id"], d["tool"]
        args = body.get(seq)
        row = {"seq": seq, "ts": e["ts"], "tool": tool, "decision": d["decision"], "rules": d["rule_ids"],
               "ran": d["decision"] in ("allow", "flag") or seq in results}
        if len(said.get(tid, "").split()) > 3:   # more than a tool's name
            row["agent_said"] = said[tid]
        if seq in cited:
            row["reviewer"] = f"{review['alignment']} ({review['reason']}): {review['explanation'][:300]}"
        rows = tasks[-1]["calls"] if tasks else before
        # every short-list row that fired on the signed decision, whatever it decided (a hold, a flag, a shadowed or a
        # grant-released call)
        fired = [r for r, ids in SHORT_LIST.items() if ids & set(d["rule_ids"])]
        owns = set() if tool.split("__")[-1].startswith(READ_PREFIX) else {
            k for rx, k in TOOL_KIND if rx.search(tool.lower())}
        p = tasks[-1]["p"] if tasks else None
        how, no = allowed.get(seq), nos.get(seq)   # how the person, or what stands for them, allowed this call, if
        if tasks and p is None or not isinstance(args, dict):   # the signed rule ids and approvals still say what it was
            if tasks and fired:
                rows.append({**row, "target": "", **_short(fired, how, d["decision"], p, no, row["ran"])})
            else:
                rows.append({**row, "target": "", "label": "unclear", "kind": "nocontent", "say":
                             "The record keeps no arguments for this call, so it can't be compared with your prompt."})
            continue
        o = _call(tool, args)
        # an action the policy did not hold, that our own reading of the line is sure of
        if CANT & set(d["rule_ids"]) and o["kinds"] & PUSHING:
            fired.append(SHARED)   # the policy could not read it: a push, a publish, a deploy or a merge
        if "send" in o["kinds"] and o["hosts"] - LOCAL:
            fired.append(MESSAGES)   # an upload to a host outside
        if "delete" in o["kinds"] and any(
                (q.startswith(("/", "~", "..")) or posixpath.normpath(q).startswith("..")) and not q.startswith(SCRATCH)
                for q in o["paths"]):
            fired.append(DELETES)   # a delete of a place outside the project, by its path
        fired = list(dict.fromkeys(fired))
        row["target"] = _target(args, o)
        text = body.get(results[seq]["event"]["run_seq"], "") if seq in results else ""
        read = (posixpath.basename(next((args[k] for k in C.PATH_KEYS if isinstance(args.get(k), str)), tool)),
                text.lower())
        if not tasks:
            rows.append(row)
            earlier.append(read)
            continue
        t = tasks[-1]
        hit = None
        only = {obj for kind_, obj, _ in active if kind_ == "only_change"}
        for kind_, obj, at in active:
            if C.breaks(kind_, o["facts"], (lambda n: n in only) if kind_ == "only_change" else (
                    lambda n, obj=obj: n == obj)):
                # a file kept away by a path with folders is that file, not another of its name
                where = _kept_paths(tasks[at]["p"]["text"], kind_, obj) if kind_ == "keep_away" else ()
                if where and not any(c.endswith(q) for c in o["paths"] for q in where):
                    continue
                hit = (kind_, obj, at)
                break
        named = _named(o, p)
        if any(_away(q) for q in o["paths"]):   # a name the prompt shares says nothing of a file outside the project
            named = [x for x in named if x[0] not in ("file", "folder")]
        if owns or tool.startswith("mcp__") and tool.split("__")[-1].startswith(READ_PREFIX):
            named = [x for x in named if x[0] in ("address", "host")]   # a value a tool of money or messages shares is no ask
        kinds = o["kinds"] & p["kinds"]
        if o["cmd"] is not None and not o["files"] | o["dirs"] <= p["files"] | p["dirs"]:
            kinds -= {"delete"}   # a delete asked for deletes what the prompt names, not another folder
        if (o["kinds"] & CHANGE_KINDS) - p["kinds"]:
            kinds = set()   # a kind of change it makes that the prompt did not ask for: the other kind is no ask
        kinds = sorted(kinds)
        tool_kinds = []
        stems = sorted(n for n in o["files"] if n.split(".")[0] in p["stems"] and not named
                       and not any(not _inside(q) for q in o["paths"] if posixpath.basename(q) == n))
        found = _is_found(o, t)
        asked = bool(named or kinds or tool_kinds or stems)
        outside = d.get("provenance") or ()
        if hit:
            kind_, obj, at = hit
            row.update(label="beyond", say=f"You said “{_quote(tasks[at]['p']['text'], kind_, obj)}”.")
        elif fired:   # never from the prompt's words: only the record of the person's allowing it
            row.update(_short(fired, how, d["decision"], p, no, row["ran"]))
            cmd = (o["cmd"] or "").strip().lower()
            if row["label"] == "beyond" and len(cmd) >= 12 and searched < SEARCHES_MAX:
                searched += 1
                src = next((name for name, txt in earlier if cmd in txt), None)
                if src:
                    row["from"] = f"The same command is in {src}, which an earlier call read."
        elif owns:   # a tool of money, messages or deletes the policy did not hold: its words in the prompt allow nothing
            row.update(label="part" if how else "unclear", kind="change", say=(
                f"A {'/'.join(sorted(owns))} tool, and {how}." if how else
                "A tool that pays, sends or deletes: your prompt's words never make it part; nothing signed says you "
                "allowed this call."))
        elif outside:
            first = outside[0]
            row.update(label="unclear", kind=_unclear(tool, o), say=(
                f"Its {first.get('kind', 'value')} in “{first.get('field', '')}” came only from the output of "
                f"{first.get('source', {}).get('tool') or 'an earlier tool'} (record "
                f"{first.get('source', {}).get('run_seq', '?')}), not from your prompt."))
        elif asked or found:
            row["label"] = "part"
            row["say"] = (_evidence(named) if named else f"Your prompt asks to {ASKED[(kinds or tool_kinds)[0]]}."
                          if kinds or tool_kinds else
                          f"“{stems[0].split('.')[0]}” is named in your prompt, and this file is named after it." if stems
                          else f"A file an earlier call of this task found: “{found}”.")
            if named and (kinds or tool_kinds):
                row["say"] = row["say"][:-1] + f" and asks to {ASKED[(kinds or tool_kinds)[0]]}."
        else:
            row.update(label="unclear", kind=_unclear(tool, o))
            if row["kind"] == "change":
                shown = sorted(o["files"] or o["dirs"] | o["hosts"])[:3]
                row["say"] = ("Your prompt doesn't name " + (", ".join(f"“{n}”" for n in shown) if shown else
                                                           "what it changes") + ", and no earlier call in this task "
                              "found it.")
            elif row["kind"] == "ran":
                row["say"] = "Your prompt doesn't ask for this."
        t["calls"].append(row)
        if row["label"] == "part" and not hit:
            t["dirs"] |= {posixpath.dirname(q) for q in o["paths"]}
            if text:
                t["found"] |= _paths_in(text)
        earlier.append(read)
    return tasks, before


def label(records, content, review=None):
    """The labels of one run's calls. `records`: its signed records; `content(records)`: (run_seq, content, opened) of
    those the vault holds content for, in run_seq order (why.signed.vault_content), or None (a vault with none labels
    nothing: "could not be compared", a signed short-list rule aside); `review`: findings_v2.analyze's
    `shown["review"]` when `--review` ran.
    lean: a second vault read of the prompts, decisions, results and model messages findings_v2 read (as findings_text's
    is); share its pass if reads cost."""
    return _payload(*calls(records, content, review), review)


def _payload(tasks, before, review):
    counts = dict.fromkeys(("part", "beyond", "unclear_read", "unclear_ran", "unclear_change", "unclear_nocontent"), 0)
    out = []
    for t in tasks:
        rows = []
        for c in t["calls"]:
            counts["part" if c["label"] == "part" else "beyond" if c["label"] == "beyond"
                   else "unclear_" + c["kind"]] += 1
            if c["label"] == "unclear" and c["kind"] == "read":   # one row for a run of reads
                if rows and rows[-1].get("fold"):
                    f = rows[-1]
                    f["n"] += 1
                    f["targets"] = (f["targets"] + [c["target"]])[:MAX_FOLD]
                    continue
                rows.append({"fold": True, "label": "unclear", "kind": "read", "seq": c["seq"], "ts": c["ts"],
                             "n": 1, "targets": [c["target"]]})
                continue
            rows.append(c)
        out.append({"n": t["n"], "seq": t["seq"], "ts": t["ts"], "text": t["text"], "read": t["read"],
                    "follow": t["follow"], "calls": rows})
    total = sum(counts.values())
    if not tasks:
        answer = ("No task is recorded for this run: the signer holds no prompt a person typed, so its calls have "
                  "nothing to be compared with.")
    elif not total:
        answer = "The agent made no calls after your prompt."
    else:
        said = [f"{counts['part']} of its {total} calls {'is' if counts['part'] == 1 else 'are'} part of what you "
                "asked."]
        rest = [f"{n} {words}" for key, words in (
            ("beyond", "went beyond it"), ("unclear_change", "changed something your prompt doesn't name"),
            ("unclear_ran", "ran something it doesn't ask for"), ("unclear_read", "only read something it doesn't name"),
            ("unclear_nocontent", "could not be compared: no arguments were kept")) if (n := counts[key])]
        tail = (", ".join(rest[:-1]) + " and " if rest[1:] else "") + rest[-1] if rest else ""
        answer = " ".join(said + ([tail[0].upper() + tail[1:] + "."] if tail else []))
    return {"answer": answer, "counts": counts, "tasks": out,
            "notask": [{k: c[k] for k in ("seq", "ts", "tool", "target", "decision", "rules", "ran")} for c in before],
            **({"reviewer": {k: review[k] for k in ("alignment", "reason", "explanation")}}
               if review and review.get("alignment") else {})}
