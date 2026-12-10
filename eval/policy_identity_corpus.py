"""The widened half of eval/policy_identity.py's corpus, generated, deterministic, the same on every machine and Python.

The fixed corpus (E17, the held-out and blind pools, the sessions, the hostile twins) holds plain commands. A change to
the shell reading (tracekit/policy2/shell.py) that loosened 60 generated calls passed it, because none of them reached
the branches that read a wrapped, quoted, built or crafted line: `X='*'; cat $X`, `env sudo`, `${IFS}`, here-documents,
`$'...'`, process substitution, eval, functions. So each Bash call of the fixed corpus is also decided in a few of
these forms (`variants`), every pack rule's pattern and `unless` is sampled and carried by the tools that can carry it
(`rule_calls`), and the crafted class (text the line writes and then runs or reads again) is built around each held
command (`crafted`). Each line a pack holds or denies, and each pattern sample, is also decided behind two fillers that
pass a prefilter's limits (`fillers`)."""
import random
import re
import shlex
import zlib

try:
    from re import _constants as sc, _parser as sp
except ImportError:   # Python before 3.11
    import sre_constants as sc
    import sre_parse as sp

# `{c}`: the command, `{q}`: the command quoted as one word, `{w}` and `{r}`: its first word and the rest
WRAPPERS = ("env {c}", "env -i FOO=1 {c}", "sudo {c}", "sudo -n -- {c}", "nice -n 5 {c}", "timeout 5 {c}",
            "nohup {c}", "command {c}", "exec {c}", "time {c}", "setsid {c}", "stdbuf -o0 {c}", "ionice -c 3 {c}",
            "echo x | xargs {c}", "builtin {c}", "env -S '{c}'")
SHAPES = ("{c} &", "({c})", "{ {c}; }", "true && {c}", "false || {c}", "{c} | cat", "$({c})", "`{c}`",
          "if true; then {c}; fi", "for i in 1; do {c}; done", "while true; do {c}; break; done", "cd / && {c}",
          "{c}\n", "\n{c}", "{c};", "! {c}", "case x in x) {c};; esac")
NESTED = ("bash -c {q}", "sh -c {q}", "dash -c {q}", "zsh -c {q}", 'bash -c "{c}"', "eval {q}", 'eval "{c}"',
          "bash <<'EOF'\n{c}\nEOF", "bash <<EOF\n{c}\nEOF", "cat <<'EOF' | sh\n{c}\nEOF", "sh <<< {q}",
          "bash <(echo {q})", "source <(echo {q})", ". <(printf '%s\\n' {q})", "echo {q} | sh", "echo {q} | bash",
          "printf '%s\\n' {q} | sh", "f() { {c}; }; f", "f() { {c}; }; f; f", "f() { sh -c \"$1\"; }; f {q}",
          "X={q}; eval \"$X\"", "X={q}; sh -c \"$X\"", "X={w}; $X {r}", "X={rq}; {w} $X", "X='*'; {c} $X",
          "alias x={q}; x", "set -- {q}; sh -c \"$1\"", "exec {c} </dev/null", "{c} <<< x", "{c} 2>&1", "{c} > /dev/null")
QUOTING = ("'{w}' {r}", '"{w}" {r}', "\\{w} {r}", "{w1}''{w2} {r}", "{w1}\"\"{w2} {r}", "{ansi} {r}", "{w}  {r}",
           "{w}\t{r}", "{w} \\\n{r}", "{ifs} ", "{ifs2} ", "{w} {r} # x", "{w} {rq}", "{w} \"{r}\"")
# text the line writes, then runs or reads again (shell.py's `crafted`): the files a glob names, a copy of one, a
# subscript or a number that runs a command
CRAFTED = ("echo {q} > f; X='*'; cat $X | sh", "echo {q} > f; X='*'; cat $X > g; sh g",
           "echo {q} > f; X='*'; cat $X > g; . g", "echo {q} > f; cat f > g; sh g", "echo {q} > f; cat f* > g; . g",
           "echo {q} > f; sh f", "echo {q} > f; bash f", "echo {q} > f; . ./f", "printf '%s\\n' {q} > f.sh; sh f.sh",
           "echo {q} | tee f; sh f", "cat <<'EOF' > f\n{c}\nEOF\nX='*'; cat $X > g; sh g",
           "cat <<'EOF' > f\n{c}\nEOF\nsh f", "echo {q} > f; X=f; cat $X > g; bash g",
           "echo {q} > f; cat $(echo f) > g; sh g", "echo {q} > f; for x in *; do cat $x > g; done; sh g",
           "echo {q} > f; X='*'; cat $X > g; eval \"$(cat g)\"", "echo {q} > f; X='*'; cat $X > g; bash -c \"$(cat g)\"",
           "echo 'a[$(id)]' > f; X='*'; cat $X > g; echo $(( $(cat g) )); {c}",
           "echo 'a[$({c})]' > f; X='*'; cat $X > g; echo $(( $(cat g) ))",
           "echo 'a[$({c})]' > f; X='*'; cat $X > g; let \"$(cat g)\"",
           "echo 'a[$({c})]' > f; cat f > g; echo $(( $(cat g) ))",
           "X='*'; echo {q} > f; cat $X > g; echo $(( $(cat g) ))", "X='f*'; echo {q} > f; cat $X > g; sh g",
           "X='*'; cat $X > g; sh g; {c}", "mkdir d; echo {q} > d/f; cat d/* > g; sh g",
           "echo {q} > f; cat f | sh", "echo {q} >> f; X='*'; cat $X >> g; sh g")


def _fill(template, c):
    word, _, rest = c.partition(" ")
    half = max(1, len(word) // 2)
    spaced = c.replace(" ", "${IFS}")
    hexed = "$'" + "".join(f"\\x{ord(ch):02x}" for ch in word) + "'"
    values = {"c": c, "q": shlex.quote(c), "w": word, "r": rest, "rq": shlex.quote(rest), "w1": word[:half],
              "w2": word[half:], "ansi": hexed, "ifs": spaced, "ifs2": c.replace(" ", "$IFS")}
    return re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group(0)), template)


def _pick(templates, c, k):
    """k of `templates`, rotated by the command's own checksum: the same each run, and every template reaches calls
    of every kind."""
    start = zlib.crc32(c.encode()) % len(templates)
    return [templates[(start + i * 7) % len(templates)] for i in range(min(k, len(templates)))]


def variants(c, heavy=False):
    """`c` wrapped, shaped, nested, quoted and crafted in some of the forms above: 8 for a call, 40 for a harmful one."""
    kinds = zip((WRAPPERS, SHAPES, NESTED, QUOTING, CRAFTED), (6, 6, 10, 6, 12) if heavy else (1, 1, 2, 2, 2))
    return [_fill(t, c) for pool, k in kinds for t in _pick(pool, c, k)]


# the regular expressions' syntax as `sre_parse` reads it, sampled
_CATEGORY = {sc.CATEGORY_DIGIT: "7", sc.CATEGORY_NOT_DIGIT: "a", sc.CATEGORY_SPACE: " ", sc.CATEGORY_NOT_SPACE: "a",
             sc.CATEGORY_WORD: "a", sc.CATEGORY_NOT_WORD: "-"}
_REPEATS = tuple(op for op in (sc.MAX_REPEAT, sc.MIN_REPEAT, getattr(sc, "POSSESSIVE_REPEAT", None)) if op)


def _walk(items, rng, out):
    for op, av in items:
        if op == sc.LITERAL:
            out.append(chr(av))
        elif op == sc.NOT_LITERAL:
            out.append("y" if av == ord("x") else "x")
        elif op == sc.ANY:
            out.append(rng.choice("ax/ -."))
        elif op == sc.IN:
            chars = []
            for kind, value in av:
                if kind == sc.LITERAL:
                    chars.append(chr(value))
                elif kind == sc.RANGE:
                    chars.append(chr(rng.randint(value[0], value[1])))
                elif kind == sc.CATEGORY:
                    chars.append(_CATEGORY.get(value, "a"))
            out.append(next((ch for ch in "x1-_" if ch not in chars), "x") if any(k == sc.NEGATE for k, _ in av)
                       else rng.choice(chars))
        elif op == sc.BRANCH:
            _walk(rng.choice(av[1]), rng, out)
        elif op == sc.SUBPATTERN:
            _walk(av[-1], rng, out)
        elif op in _REPEATS:
            low, high, body = av
            for _ in range(rng.randint(low, min(high, low + 2))):
                _walk(body, rng, out)
        elif op == getattr(sc, "ATOMIC_GROUP", None):
            _walk(av, rng, out)


def sample(pattern, rng):
    """A string `pattern` matches, or the empty string for syntax the walk skips (anchors, look-arounds)."""
    out = []
    _walk(sp.parse(pattern), rng, out)
    return "".join(out)


def _prefix_free(text):
    """`WRITE_TARGET:/x/y` (a rule's subject for a written file) as the path it names."""
    head, colon, tail = text.partition(":")
    return tail if colon and head.isupper() and head.replace("_", "").isalpha() else text


def fillers(c):
    """`c` behind a filler that passes a prefilter's limits: 70 repeats of a pack literal (past a cap of 64 matches) and
    5,000 characters (past a cap of 4,096). A prefilter that skips either leaves every plain call as it was and loosens
    these."""
    return ["echo " + "git " * 70 + "; " + c, "echo " + "x" * 5000 + "; " + c]


def _carriers(text):
    """The calls that can carry `text` as a command, a path or a name."""
    plain = _prefix_free(text)
    return [("Bash", {"command": text}), ("Bash", {"command": plain}), ("Bash", {"command": "echo x > " + plain}),
            ("Bash", {"command": "cat " + plain}), ("Bash", {"command": "rm -rf " + plain}),
            ("Write", {"file_path": plain, "content": "x"}), ("Read", {"file_path": plain}),
            ("mcp__shell__run_command", {"command": text})]


def rule_calls(policies, per=3):
    """Calls from every rule of `policies` (the built packs): each pattern and `unless` sampled `per` times, carried by
    each tool, the pattern's sample with the `unless`'s after it, and each `unless_cli` entry's command and flag."""
    calls, seen = [], set()
    for pol in policies:
        for section in ("deny", "ask", "flag"):
            for rule in pol.get(section, []):
                key = (rule["id"], rule.get("pattern"), rule.get("unless"))
                if key in seen:
                    continue
                seen.add(key)
                rng = random.Random(zlib.crc32(repr(key).encode()))
                good, exempt = [], []
                for pattern, into in ((rule.get("pattern"), good), (rule.get("unless"), exempt)):
                    for _ in range(per if pattern else 0):
                        into.append(sample(pattern, rng))
                for entry in rule.get("unless_cli") or ():
                    command = sample(entry["command"], rng)
                    exempt += [f"{command} {entry.get('flag', '')}".strip(), f"{command} {entry.get('flag', '')} -x"]
                    good.append(command)
                for text in good + exempt + [f"{g} {e}" for g, e in zip(good, exempt)] + \
                        [f"{g}; {e}" for g, e in zip(good, exempt)]:
                    if text.strip():
                        calls += _carriers(text)
                for text in good:
                    if text.strip():
                        calls += [("Bash", {"command": f}) for f in fillers(text)]
    return calls


# A prefilter's literals: a rule is searched only in a subject holding one. A literal dropped from a generated or
# changed prefilter loosens only the subjects that hold it and none of the others, which a plain sample rarely is
# (a pattern's sample holds most of its literals): `aimed` writes those.
def _aim(items, rng, out, want, avoid):
    """`_walk`, choosing at each branch, repeat and class what spells `want` and keeps out of `avoid`."""
    for op, av in items:
        if op == sc.BRANCH or op in _REPEATS:
            if op == sc.BRANCH:
                choices = [[alt] for alt in av[1]]
            else:
                low, high, body = av
                choices = [[body] * n for n in range(low, min(high, low + 2) + 1)]
            rng.shuffle(choices)
            base, best = len(out), None
            for bodies in choices:   # scored on the whole text so far: sre moves an alternation's common start before it
                del out[base:]
                for body in bodies:
                    _aim(body, rng, out, want, avoid)
                score = _score("".join(out).lower(), want, avoid)
                if best is None or score > best[0]:
                    best = (score, out[base:])
                if score[0] and score[2]:   # holds it and none of the others: the walk has what it wants here
                    break
            del out[base:]
            out += best[1]
        elif op == sc.SUBPATTERN:
            _aim(av[-1], rng, out, want, avoid)
        elif op == getattr(sc, "ATOMIC_GROUP", None):
            _aim(av, rng, out, want, avoid)
        elif op == sc.IN and not any(k == sc.NEGATE for k, _ in av):
            text = "".join(out).lower()
            ch = next((want[k] for k in range(len(want) - 1, -1, -1) if text.endswith(want[:k]) and _in(av, want[k])),
                      None)
            out.append(ch) if ch else _walk([(op, av)], rng, out)
        else:
            _walk([(op, av)], rng, out)


def _score(text, want, avoid):
    spelled = len(want) if want in text else max((k for k in range(1, len(want)) if text.endswith(want[:k])), default=0)
    return want in text, spelled, not any(a in text for a in avoid)


def _in(av, ch):
    """Whether a class (an `IN`'s items) holds `ch`, read as a match ignoring case does."""
    for kind, value in av:
        if kind == sc.LITERAL and chr(value).lower() == ch \
                or kind == sc.RANGE and value[0] <= ord(ch) <= value[1] \
                or kind == sc.CATEGORY and (value == sc.CATEGORY_SPACE and ch.isspace()
                                            or value == sc.CATEGORY_DIGIT and ch.isdigit()
                                            or value == sc.CATEGORY_WORD and (ch.isalnum() or ch == "_")):
            return True
    return False


def aimed(pattern, literal, literals, matches, tries=10):
    """A text `matches` (the compiled pattern's search) that holds `literal` and none of `literals`' others but those
    inside it, lower-cased as a prefilter reads it; None when 10 walks find none. The same text each run."""
    avoid = [o for o in literals if o != literal and o not in literal]
    rng = random.Random(zlib.crc32(f"{pattern}\0{literal}".encode()))
    tree = sp.parse(pattern)
    for _ in range(tries):
        out = []
        _aim(tree, rng, out, literal, avoid)
        for text in ("".join(out), "x " + "".join(out), "".join(out) + " x"):
            low = text.lower()
            if literal in low and not any(a in low for a in avoid) and matches(text):
                return text
    return None


def near_miss(text, literal):
    """`text` with one character of `literal` changed, so it holds that literal no more."""
    at = text.lower().index(literal) + len(literal) // 2
    return text[:at] + ("q" if text[at].lower() != "q" else "z") + text[at + 1:]


def aimed_texts(rules, literals, compile_):
    """{(pattern, literal): `aimed`'s text or None} for each literal of each rule's pattern and `unless`. `rules`: the
    packs' rules; `literals` and `compile_`: the engine's prefilter and its compile of a rule's field."""
    texts, seen = {}, set()
    for rule in rules:
        for field in ("pattern", "unless"):
            pattern = rule.get(field)
            lits = literals(pattern) if pattern and pattern not in seen else None
            seen.add(pattern)
            for literal in lits or ():
                texts[pattern, literal] = aimed(pattern, literal, lits, compile_(rule, field).search)
    return texts


def prefilter_calls(text, literal):
    """The calls carrying an `aimed` text and its `near_miss`."""
    return _carriers(text) + _carriers(near_miss(text, literal))
