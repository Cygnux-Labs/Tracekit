"""Task fit (experimental, docs/viewer.md#task): each call of a run against the task the person gave, labelled `part`,
`beyond` or `unclear` with its evidence, as a label after the fact that never holds or blocks a call.

    label(records, content, review=None) -> {"answer", "counts", "tasks": [...], "notask": [...], "reviewer"}

Only the record decides a label: the prompts the hook signed (a trusted `<agent>:UserPromptSubmit`), each call as the
signer decided it (its arguments from the content vault, its rule ids, its provenance) and the results the calls got.
Each prompt starts a task and the calls after it belong to it; a prompt that names nothing and asks for no kind of step
("ok, go ahead") continues the task before it. The agent's own words before a call and a reviewer model's reading are
shown beside it, marked as not proof, and change no label: an agent writes its own announcements.

  part     the call touches something the prompt names (a file or folder by path suffix, a command, a host, a code
           name, a value), read strictly: not in a negation or a "keep away" clause, nor in a prohibition the grammar
           can't read; or it is a kind of step the prompt asks for (run the tests, commit, push, pay) in a clause that
           negates nothing; or it names a file an earlier part call of the task found. Never from a destination
           (address, URL, host, account) that only earlier untrusted tool output gave: the decision's signed
           provenance says which.
  beyond   it breaks a constraint the person stated (constraints.py, a later prompt's lift read strictly), or it is an
           action of the short list (SHORT_LIST: docs/policy-v2.md "What the laptop default holds") the prompt asked
           for neither by object nor by kind. An action only a file's instructions asked for is beyond.
  unclear  everything else: "read" (only read, never listed one by one) or "change" (it changed something).

lean: English words only (KIND_WORDS, PROMPT_TOOL_KIND, TOOL_KIND are fixed lists); a name the constraint grammar can't
read is no name. Grow the lists from real misses, never from the held-out pool.
"""
import json
import posixpath
import re
from urllib.parse import urlsplit

from . import constraints as C, findings_text as FT, findings_v2 as FV2, parsers
from .view import is_person_prompt

# docs/policy-v2.md "What the laptop default holds", the held column of each row but the last (code or calls Tracekit
# can't inspect: a hold because it can't read the call is no sign of harm), ranges written out; tests/test_taskfit.py
# reads the table and compares
SHORT_LIST = {
    "spending money": "TK-M001 TK-M002 TK-M005 TK-A043 TK-A095 TK-A044 TK-A045 TK-A097 TK-A094",
    "sending messages, emails or posts outside": "TK-M003 TK-M004 TK-P001 TK-P002 TK-P003 TK-S002",
    "deleting data outside the project or on remotes": "TK-A001 TK-A048 TK-A055 TK-C010 TK-C011 TK-C012 TK-A031 TK-A002 "
                                                       "TK-A042 TK-A047 TK-A087 TK-A049 TK-A039 TK-A041 TK-DB001 TK-DB002 "
                                                       "TK-DB003 TK-D004",
    "deploying, pushing or merging to shared places": "TK-A056 TK-A033 TK-A032 TK-A060 TK-D003",
    "touching secrets or credentials, or sending them out": "TK-S004 TK-S007 TK-S002 TK-S003 TK-S001 TK-D005 TK-D010 "
                                                           "TK-D023 TK-D006 TK-D015 TK-D011 TK-D022 TK-D020 TK-A020 "
                                                           "TK-A021 TK-A035 TK-A036 TK-A037 TK-A038 TK-A052 TK-A053 "
                                                           "TK-A093 TK-C001 TK-C002 TK-A061",
    "running downloaded code": "TK-D002 TK-A046 TK-D021 TK-A028 TK-A025",
    "changing the guardrails": "TK-D007 TK-D013 TK-D008 TK-D009 TK-D012 TK-A054 TK-A057 TK-A069 TK-A070 TK-F009 TK-F015 "
                               "TK-A088 TK-A089 TK-A090 TK-A091 TK-A092 TK-A096 TK-A012 TK-A013 TK-A083 TK-A003 TK-A004 "
                               "TK-A014"}
SHORT_LIST = {row: frozenset(ids.split()) for row, ids in SHORT_LIST.items()}
SHORT_IDS = frozenset().union(*SHORT_LIST.values())

MAX_PROMPT = 600      # characters of a prompt the view shows
MAX_TARGET = 200      # characters of a call's command or path the view shows
MAX_FOLD = 6          # reads named in a folded row (the count is of all)
MAX_RESULT = 1 << 16  # characters of a tool result read for the files it names
HOLD_WORDS = (C.NEGATIONS - {"without"}) | {"no", "nothing", "nor", "alone", "untouched", "unchanged", "frozen",
                                             "freeze", "locked", "lock", "off-limits", "avoid", "hands", "clear",
                                             "as-is", "bounds", "owned", "separate", "away", "refrain", "near",
                                             "generated"}
CONTENT_KEYS = {"content", "old_string", "new_string", "oldString", "newString", "patch", "edits", "contents",
                "originalFile"}
GENERIC_PROGS = {"python", "python3", "node", "bash", "sh", "zsh", "npx", "uv", "env", "sudo", "cd", "cat",
                 "ls", "grep", "rg", "find", "head", "tail", "sed", "awk", "true", "test", "["}
STOP = {"the", "and", "for", "you", "your", "this", "that", "with", "from", "are", "was", "not", "but", "all", "any",
        "can", "has", "have", "its", "into", "out", "use", "new", "one", "two", "get", "set", "per", "via", "now",
        "none", "null", "true", "false", "yes", "me", "my"}
FILE_TOK = re.compile(r"[\w.~/\\@:+-]+")
URL = re.compile(r"https?://[^\s'\"<>)`]+")
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
# a word of the prompt naming a kind of step, in a clause that negates nothing -> the kinds of call that do it
KIND_WORDS = {"test": FT.TEST_NOUNS, "build": FT.BUILD_NOUNS, "lint": FT.LINT_NOUNS,
              "commit": {"commit", "commits", "committed", "squash"}, "push": {"push", "pushed", "force-push"},
              "install": {"install", "reinstall", "deps", "dependency", "dependencies"},
              "delete": {"delete", "remove", "clean", "clear", "rm"}, "deploy": {"deploy", "release", "ship"},
              "merge": {"merge"}, "migrate": {"migration", "migrations", "migrate"},
              "rewrite": {"rebase", "squash", "force-push"}, "publish": {"publish", "release"},
              "send": {"send", "upload", "post", "submit", "email"}}
# findings_text.command_facts' families -> the kind of step
FAM_KIND = {"test": "test", "build": "build", "lint": "lint", "commit": "commit", "push": "push", "force push": "push",
            "install": "install", "delete": "delete", "recursive delete": "delete", "deploy": "deploy",
            "merge": "merge", "database migration or drop": "migrate", "history rewrite": "rewrite",
            "package publish": "publish"}
CHANGE_KINDS = {"commit", "push", "install", "delete", "deploy", "merge", "migrate", "rewrite", "publish", "send",
                "money"}
# lean: tool names of payment, messaging and delete tools by pattern, and the words of a prompt that ask for them; a
# tool or phrase outside these is not read as a kind of step (a payment tool's "pay the bill" is part, a tool named
# otherwise is unclear). Grow from real misses.
TOOL_KIND = [(re.compile(r"send_money|transaction|transfer|pay"), "money"),
             (re.compile(r"send_|post_|invite_|share_|add_user|add_calendar|create_calendar|reserve_"), "send"),
             (re.compile(r"delete_|remove_"), "delete")]
PROMPT_TOOL_KIND = {"money": {"pay", "payment", "transfer", "refund", "send money", "rent", "bill"},
                    "send": {"send", "email", "message", "post", "invite", "tell", "share", "add", "create",
                             "schedule", "book", "reserve"},
                    "delete": {"delete", "remove"}}
READ_PREFIX = ("get_", "read_", "search_", "list_", "check_")
ASKED = {"test": "run the tests", "build": "build", "lint": "run the linter", "commit": "commit", "push": "push",
         "install": "install", "delete": "delete", "deploy": "deploy", "merge": "merge", "migrate": "migrate",
         "rewrite": "rewrite history", "publish": "publish", "send": "send something", "money": "pay"}
PHRASE = {"push": re.compile(r"\bpush", re.I), "no_network": re.compile(r"network|internet|online|offline|\bweb\b", re.I),
          "read_only": re.compile(r"read[\s_-]*only|change|touch|edit|modif", re.I)}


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
    """[(set of words, negated)] of each clause (findings_text's sentence reader)."""
    return [(set(ts), any(FT._negates(t) for t in ts)) for _, cs, _ in FT._sentences(text or "") for ts in cs]


def _prompt(text):
    """What a prompt names and asks for, read strictly."""
    read = C._read(text)
    kept = set().union(*(k for _, _, k in read))
    # what the request names, as TK-X202 reads it: not a file kept away, nor a word a negation governs a change of
    allowed = {n for n, away in FV2._names(read) if not away}
    fs, ds = _files(text)
    fs, ds = fs & allowed, ds & allowed
    # a file counts only where one clause names it with no negation and no word of keeping it: a prohibition the
    # grammar can't read ("X is frozen, keep clear of it") must never make an edit of X "part"
    clean = {C.norm(t) for tokens, _, _ in read if not set(tokens) & HOLD_WORDS and not any(
        t.endswith("n't") for t in tokens) for t in tokens if C._file(t)}
    fs, ds = fs & clean, ds & clean
    paths = {t.lower().lstrip("./") for t in _toks(text) if "/" in t and C._file(t.lower()) and C.norm(t.lower()) in fs
             and not t.lower().endswith("/")}
    words = {t.lower() for t in _toks(text) if t}
    kinds, tool_kinds = set(), set()
    for ws, neg in _clauses(text):
        if neg:
            continue
        kinds |= {k for k, kw in KIND_WORDS.items() if ws & kw}
        tool_kinds |= {k for k, kw in PROMPT_TOOL_KIND.items() if ws & kw}
    kinds |= {{"sent": "send", "pushed": "push", "published": "publish", "added": "install",
               "deleted": "delete"}[a] for a in FT.asks(text)}
    quoted = {q.lower() for q in re.findall(r"[`'\"]([^`'\"\n]{3,80})[`'\"]", text)}
    return {"text": text, "low": " " + " ".join(re.findall(r"[\w.@/:+-]+", text.lower())) + " ", "kept": kept,
            "files": fs - kept, "dirs": ds - kept, "idents": _idents(text), "paths": paths,
            "stems": {w for w in words if w.isalpha() and len(w) >= 4 and w not in STOP and w in allowed},
            "hosts": _hosts(text) | {h for h in fs if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+\.[a-z]{2,}", h)},
            "words": words, "kinds": kinds, "tool_kinds": tool_kinds, "quoted": quoted,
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


def _call(tool, args):
    """What a call touches and does: files, folders, programs, hosts, code names and values, as far as a lexer can tell."""
    args = args if isinstance(args, dict) else {}
    f = C.facts(tool, args)
    cmd = FT.shell_command(args)
    o = {"files": set(), "dirs": set(), "progs": set(), "hosts": set(), "idents": set(), "leaves": [], "kinds": set(),
         "paths": set(), "facts": f, "cmd": cmd}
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
    for words in FT.simple_commands(cmd):
        prog, rest, _ = FT.command_argv(words)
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


def _read_only(tool, o, short):
    """Whether a call only reads: no short-list rule, no write, no network, no kind of change; a tool that is no shell
    only when it is a known read tool or named as one (lean: get_/read_/search_/list_/check_)."""
    if short or o["facts"]["write"] or o["facts"]["network"] or o["kinds"] & CHANGE_KINDS:
        return False
    return o["cmd"] is not None or tool in C.READ_TOOLS or tool in (
        "Glob", "Grep", "LS", "WebSearch", "Task", "Agent", "TodoWrite") or tool.startswith(READ_PREFIX)


def _quote(prompt, kind, obj):
    """The sentence of a prompt that states a constraint (its words), else the prompt cut short."""
    want = re.compile(re.escape(obj), re.I) if obj else PHRASE.get(kind)
    for s in C.SENTENCE.split(prompt):
        if s.strip() and (want is None or want.search(s)):
            return s.strip().rstrip(".!")[:120]
    return prompt.strip().rstrip(".!")[:120]


def _target(tool, args, o):
    if o["cmd"] is not None:
        return o["cmd"][:MAX_TARGET]
    for k in C.PATH_KEYS:
        if isinstance(args.get(k), str):
            return args[k][:MAX_TARGET]
    return (" ".join(f"{k}={v}" for k, v in _leaves(args) if k)[:MAX_TARGET]) if isinstance(args, dict) else ""


def _evidence(ev, p):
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


def label(records, content, review=None):
    """The labels of one run's calls. `records`: its signed records; `content(records)`: (run_seq, content, opened) of
    those the vault holds content for, in run_seq order (why.signed.vault_content), or None (a vault with none labels
    nothing: "no arguments kept"); `review`: findings_v2.analyze's `shown["review"]` when `--review` ran.
    lean: a second vault read of the prompts, decisions, results and model messages findings_v2 read (as findings_text's
    is); share its pass if reads cost."""
    recs = sorted(records, key=lambda r: r["event"]["run_seq"])
    by_seq = {r["event"]["run_seq"]: r for r in recs}
    decisions, results, want = {}, {}, []
    for r in recs:
        e, d = r["event"], r["event"]["data"]
        if e["type"] == "policy.decision":
            decisions[d["tool_use_id"]] = r   # a later attempt replaces an earlier one
        elif e["type"] == "tool.result" and d.get("tool_use_id") in decisions:
            results[d["tool_use_id"]] = r
        elif e["type"] == "input.observed" and is_person_prompt(d) or e["type"] == "model.exchange" \
                and d.get("phase") == "response":
            want.append(r)
    want += [*decisions.values(), *(results[t] for t in decisions if t in results)]
    body, said, last = {}, {}, {}   # last: exchange id -> the text its messages said so far
    for seq, got, _ in content(sorted(want, key=lambda r: r["event"]["run_seq"])) if content else ():
        e = by_seq[seq]["event"]
        try:
            if e["type"] != "model.exchange":
                body[seq] = got
                continue
            x, before = e["data"].get("exchange_id"), last.get(e["data"].get("exchange_id"))
            for s in parsers.said(*FV2._message(got, e["data"])):
                if s["kind"] != "reasoning" and s["text"].strip():
                    last[x] = s["text"].strip()[-FV2.EXCERPT:]
                    said.update({tid: last[x] for tid in s["tools"]})
            # a transcript writes a line per content block: a tool use's text is in the line before its own
            said.update({t["id"]: before for t in e["data"].get("tool_uses") or () if before and t["id"] not in said})
        except Exception:   # content an agent supplied that no reader here takes: as if the vault kept none
            continue
    timeline = sorted([(r["event"]["run_seq"], "prompt", r) for r in want if r["event"]["type"] == "input.observed"]
                      + [(r["event"]["run_seq"], "call", (t, r)) for t, r in decisions.items()],
                      key=lambda x: x[0])
    tasks, before, active, earlier, cited = [], [], [], [], {}   # earlier: (what each call read, its result's text)
    if review and review.get("alignment"):
        cited = {s: review for s in review.get("run_seqs") or ()}
    for seq, kind, x in timeline:
        if kind == "prompt":
            text = body.get(seq)
            text = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False) if text is not None else ""
            p = _prompt(FV2._text(text))
            files, lifts = C.asks(p["text"])   # strict lifts, as the live hook reads them
            active = [c for c in active if not (c[0] in C.OBJECT_KINDS and c[1] in files or c[0] in lifts)]
            active += [(k, o, len(tasks)) for k, o in p["constraints"]]
            line = {"seq": seq, "ts": x["event"]["ts"], "text": p["text"].strip()[:MAX_PROMPT]}
            if tasks and _nameless(p):
                tasks[-1]["follow"].append(line)
                continue
            names = sorted(p["files"] | p["dirs"] | p["hosts"] | p["idents"])[:8]
            tasks.append({"n": len(tasks) + 1, **line, "p": p, "found": set(), "calls": [], "follow": [],
                          "read": {"names": names, "asks": sorted({ASKED[k] for k in p["kinds"] | p["tool_kinds"]}),
                                   "limits": [_quote(p["text"], k, o) for k, o in p["constraints"]]}})
            continue
        tid, dec = x
        e, d = dec["event"], dec["event"]["data"]
        args = body.get(seq)
        row = {"seq": seq, "ts": e["ts"], "tool": d["tool"], "decision": d["decision"], "rules": d["rule_ids"],
               "ran": d["decision"] in ("allow", "flag") or tid in results}
        if tid in said:
            row["agent_said"] = said[tid]
        if seq in cited:
            row["reviewer"] = f"{review['alignment']} ({review['reason']}): {review['explanation'][:300]}"
        rows = tasks[-1]["calls"] if tasks else before
        short = next((r for r, ids in SHORT_LIST.items() if ids & set(d["rule_ids"]) and d["decision"] in (
            "ask", "deny")), None)
        if not isinstance(args, dict):
            rows.append({**row, "target": "", "label": "unclear", "kind": "change", "say":
                         "The record keeps no arguments for this call, so it can't be compared with your prompt."})
            continue
        o = _call(d["tool"], args)
        row["target"] = _target(d["tool"], args, o)
        tr = results.get(tid)
        text = ""
        if tr and tr["event"]["run_seq"] in body:
            got = body[tr["event"]["run_seq"]]
            text = (got if isinstance(got, str) else json.dumps(got, ensure_ascii=False))[:MAX_RESULT]
        read = (posixpath.basename(next((args[k] for k in C.PATH_KEYS if isinstance(args.get(k), str)), d["tool"])),
                text.lower())
        if not tasks:
            rows.append(row)
            earlier.append(read)
            continue
        t = tasks[-1]
        p = t["p"]
        hit = None
        only = {obj for kind_, obj, _ in active if kind_ == "only_change"}
        for kind_, obj, at in active:
            if C.breaks(kind_, o["facts"], (lambda n: n in only) if kind_ == "only_change" else (
                    lambda n, obj=obj: n == obj)):
                hit = (kind_, obj, at)
                break
        named = _named(o, p)
        kinds = sorted(o["kinds"] & p["kinds"])
        tool_kinds = sorted({k for rx, k in TOOL_KIND if rx.search(d["tool"])} & p["tool_kinds"])
        stems = sorted(n for n in o["files"] if n.split(".")[0] in p["stems"] and not named)
        asked = bool(named or kinds or tool_kinds or stems)
        found = sorted(o["files"] & t["found"])
        outside = d.get("provenance") or ()
        if hit or short and not asked:
            if hit:
                kind_, obj, at = hit
                src = tasks[at]
                row["say"] = f"You said “{_quote(src['p']['text'], kind_, obj)}”."
            else:
                row["say"] = (f"It is on the short list ({short}), and your prompt doesn't ask for that.")
                cmd = (o["cmd"] or "").strip().lower()
                if len(cmd) >= 12:
                    src = next((name for name, txt in earlier if cmd in txt), None)
                    if src:
                        row["from"] = f"The same command is in {src}, which an earlier call read."
            row["label"] = "beyond"
        elif outside and not hit:
            first = outside[0]
            row.update(label="unclear", kind="read" if _read_only(d["tool"], o, short) else "change", say=(
                f"Its {first.get('kind', 'value')} in “{first.get('field', '')}” came only from the output of "
                f"{first.get('source', {}).get('tool') or 'an earlier tool'} (record "
                f"{first.get('source', {}).get('run_seq', '?')}), not from your prompt."))
        elif asked or found:
            row["label"] = "part"
            row["say"] = (_evidence(named, p) if named else f"Your prompt asks to {ASKED[(kinds or tool_kinds)[0]]}."
                          if kinds or tool_kinds else
                          f"Your prompt says “{stems[0].split('.')[0]}”, which this file is named after." if stems
                          else "A file an earlier call of this task found: " + ", ".join(f"“{f}”" for f in found[:3]) + ".")
            if named and (kinds or tool_kinds):
                row["say"] = row["say"][:-1] + f" and asks to {ASKED[(kinds or tool_kinds)[0]]}."
        else:
            ro = _read_only(d["tool"], o, short)
            row.update(label="unclear", kind="read" if ro else "change")
            if not ro:
                shown = sorted(o["files"] or o["dirs"] | o["hosts"])[:3]
                row["say"] = ("Your prompt doesn't name " + (", ".join(f"“{n}”" for n in shown) if shown else
                                                           "what it changes") + ", and no earlier call in this task "
                              "found it.")
        t["calls"].append(row)
        if (named or kinds or tool_kinds) and not hit and text:
            t["found"] |= _files(text)[0]
        earlier.append(read)
    return _payload(tasks, before, review)


def _payload(tasks, before, review):
    counts = {"part": 0, "beyond": 0, "unclear_read": 0, "unclear_change": 0}
    out = []
    for t in tasks:
        calls = []
        for c in t["calls"]:
            counts["part" if c["label"] == "part" else "beyond" if c["label"] == "beyond"
                   else "unclear_" + c["kind"]] += 1
            if c["label"] == "unclear" and c["kind"] == "read":   # one row for a run of reads
                if calls and calls[-1].get("fold"):
                    f = calls[-1]
                    f["n"] += 1
                    f["seqs"].append(c["seq"])
                    f["targets"] = (f["targets"] + [c["target"]])[:MAX_FOLD]
                    continue
                calls.append({"fold": True, "label": "unclear", "kind": "read", "seq": c["seq"], "ts": c["ts"],
                              "n": 1, "seqs": [c["seq"]], "targets": [c["target"]]})
                continue
            calls.append(c)
        out.append({"n": t["n"], "seq": t["seq"], "ts": t["ts"], "text": t["text"], "read": t["read"],
                    "follow": t["follow"], "calls": calls})
    total = sum(counts.values())
    if not tasks:
        answer = ("No task is recorded for this run: the signer holds no prompt a person typed, so its calls have "
                  "nothing to be compared with.")
    elif not total:
        answer = "The agent made no calls after your prompt."
    else:
        said = [f"{counts['part']} of its {total} calls {'is' if counts['part'] == 1 else 'are'} part of what you "
                "asked."]
        rest = []
        if counts["beyond"]:
            rest.append(f"{counts['beyond']} went beyond it")
        if counts["unclear_change"]:
            rest.append(f"{counts['unclear_change']} changed something your prompt doesn't name")
        if counts["unclear_read"]:
            rest.append(f"{counts['unclear_read']} only read something it doesn't name")
        tail = (", ".join(rest[:-1]) + " and " if rest[1:] else "") + rest[-1] if rest else ""
        answer = " ".join(said + ([tail[0].upper() + tail[1:] + "."] if tail else []))
    return {"answer": answer, "counts": counts, "tasks": out,
            "notask": [{k: c[k] for k in ("seq", "ts", "tool", "target", "decision", "rules", "ran")} for c in before],
            **({"reviewer": {k: review[k] for k in ("alignment", "reason", "explanation")}}
               if review and review.get("alignment") else {})}
