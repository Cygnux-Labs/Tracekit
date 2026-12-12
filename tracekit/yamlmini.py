"""A small YAML-subset parser so policy files need no dependency (PyYAML is used when present;
tests check both give the same result for the shipped policies).

Supported: block mappings and lists (indentation), `- key: value` list items, comments,
single-quoted (backslashes literal, '' for a quote) and double-quoted (JSON escapes) strings,
plain scalars (true/false/null/~, ints, floats, strings), flow lists `[a, 'b']` and flow mappings `{a: 1, b: [c]}`,
also split over lines. Booleans are YAML 1.1's, as PyYAML reads them: true/false, yes/no and on/off, in values.
Numbers too: `_` between digits, 0b, 0x and 0 (octal) prefixes, base 60 (1:30), .inf and .nan, and an exponent only
with its sign (1.5e+3 is a float, 1.5e3 a string).
A plain key stays a string (PyYAML makes `on:` the key True): a tool named `on` in a `tools:` map stays `on`.
A leading byte order mark is skipped, as PyYAML skips it.
Not supported (rejected, not guessed): anchors, tags, block scalars (| >), multi-doc.
"""
import json
import math
import re


class YAMLError(ValueError):
    pass


# YAML 1.1's ints and floats, the ones PyYAML's safe_load resolves
_INT = re.compile(r"^[-+]?(?:0b[01_]+|0[0-7_]+|0|[1-9][0-9_]*|0x[0-9a-fA-F_]+|[1-9][0-9_]*(?::[0-5]?[0-9])+)$")
_FLOAT = re.compile(r"^(?:[-+]?[0-9][0-9_]*\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?"
                    r"|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$")
# YAML 1.1's booleans, the ones PyYAML's safe_load resolves
_TRUE = {w for v in ("true", "yes", "on") for w in (v, v.capitalize(), v.upper())}
_FALSE = {w for v in ("false", "no", "off") for w in (v, v.capitalize(), v.upper())}


def _strip_comment(line, depth=0):
    """`line` without its comment; `depth`: the flow brackets an earlier line left open. A quote opens a string only where a scalar starts (the line's start, after `- `,
    `: `, a flow `[`, `{` or `,`, or a quoted key's `:`); inside a plain scalar it is text, as in PyYAML."""
    if "#" not in line:
        return line.rstrip()

    out, q, start, dash, closed = [], None, True, False, False
    i = 0
    while i < len(line):
        c = line[i]
        if q:
            out.append(c)
            if q == "'" and c == "'":
                if i + 1 < len(line) and line[i + 1] == "'":
                    out.append("'"); i += 1
                else:
                    q, closed = None, True
            elif q == '"' and c == "\\":
                if i + 1 < len(line):
                    out.append(line[i + 1]); i += 1
            elif q == '"' and c == '"':
                q, closed = None, True
            i += 1
            continue
        if c == "#" and (i == 0 or line[i - 1] in " \t" or closed):
            break
        if c in "'\"" and start:
            q = c
        elif c in " \t":
            start = start or out[-1:] == [":"] or (out[-1:] == ["-"] and dash)
        elif (c in "[{" and start) or (c == "," and depth):
            depth += c != ","
            start = True
        elif c == ":" and closed:
            start = True
        else:
            depth -= c in "]}" and depth > 0
            dash, start = c == "-" and start, False
        closed = False
        out.append(c)
        i += 1
    return "".join(out).rstrip()


def _scalar(tok, lineno):
    t = tok.strip()
    if t == "":
        return None
    if t[0] == "'":
        if len(t) < 2 or t[-1] != "'":
            raise YAMLError(f"line {lineno}: unterminated single-quoted string")
        return t[1:-1].replace("''", "'")
    if t[0] == '"':
        try:
            return json.loads(t)
        except ValueError as e:
            raise YAMLError(f"line {lineno}: bad double-quoted string: {e}") from e
    if t[0] in "&*!|>%@`":
        raise YAMLError(f"line {lineno}: unsupported YAML feature {t[0]!r}")
    if t[0] == "[":
        if t[-1] != "]":
            raise YAMLError(f"line {lineno}: unterminated flow list")
        inner = t[1:-1].strip()
        return [] if not inner else [_scalar(x, lineno) for x in _split_flow(inner, lineno)]
    if t[0] == "{":
        if t[-1] != "}":
            raise YAMLError(f"line {lineno}: unterminated flow mapping")
        out = {}
        for item in _split_flow(t[1:-1].strip(), lineno) if t[1:-1].strip() else ():
            kv = _split_key(item.strip(), lineno)
            if kv is None:
                raise YAMLError(f"line {lineno}: a flow mapping item is not `key: value`: {item.strip()[:80]!r}")
            out[kv[0]] = _scalar(kv[1], lineno)
        return out
    if t in _TRUE:
        return True
    if t in _FALSE:
        return False
    if t in ("null", "~", "Null", "NULL"):
        return None
    if _INT.match(t):
        return _int(t)
    if _FLOAT.match(t):
        return _float(t)
    return t


def _base60(digits, zero):
    value = zero
    for d in digits:
        value = value * 60 + d
    return value


def _int(t):
    """A plain scalar _INT matched, as PyYAML builds it; one with no digits (`0x_`) stays a string."""
    s = t.replace("_", "")
    sign, s = (-1 if s[0] == "-" else 1), s.lstrip("+-")
    try:
        if ":" in s:
            return sign * _base60([int(p) for p in s.split(":")], 0)
        if s[:2] in ("0b", "0x"):
            return sign * int(s[2:], 2 if s[1] == "b" else 16)
        return sign * int(s, 8 if s[0] == "0" and s != "0" else 10)
    except ValueError:
        return t


def _float(t):
    """A plain scalar _FLOAT matched, as PyYAML builds it."""
    s = t.replace("_", "").lower()
    sign, s = (-1.0 if s[0] == "-" else 1.0), s.lstrip("+-")
    if s == ".inf":
        return sign * math.inf
    if s == ".nan":
        return math.nan
    if ":" in s:
        return sign * _base60([float(p) for p in s.split(":")], 0.0)
    return sign * float(s)


def _quoted(s):
    """Per character of flow text `s`: part of a quoted string? And is one still open at the end."""
    marks, q, start, closed, prev, i = [], None, True, False, "", 0
    while i < len(s):
        c = s[i]
        marks.append(bool(q) or (c in "'\"" and start))
        if q:
            if (q == '"' and c == "\\") or (q == c == "'" and s[i + 1:i + 2] == "'"):
                marks.append(True)
                i += 1
            elif c == q:
                q, closed = None, True
            i += 1
            continue
        if marks[-1]:
            q = c
        elif c.isspace():
            start = start or prev == ":"
        else:
            start = c in "[{," or (c == ":" and closed)
        closed = False
        prev = c if not c.isspace() else prev
        i += 1
    return marks[:len(s)], q is not None


def _split_flow(s, lineno):
    """The comma-separated items of a flow list or mapping body, nested [] and {} kept whole."""
    marks, open_ = _quoted(s)
    if open_:
        raise YAMLError(f"line {lineno}: unterminated string in flow list")
    parts, cur, depth = [], [], 0
    for c, quoted in zip(s, marks):
        if not quoted and c == "," and not depth:
            parts.append("".join(cur)); cur = []
            continue
        if not quoted:
            depth += (c in "[{") - (c in "]}")
        cur.append(c)
    parts.append("".join(cur))
    if len(parts) > 1 and not parts[-1].strip():   # a trailing comma, as in [a, b,]
        parts.pop()
    if any(not x.strip() for x in parts):
        raise YAMLError(f"line {lineno}: empty item in flow list")
    if any(x.strip().startswith("#") for x in parts):
        raise YAMLError(f"line {lineno}: a flow item can't start with #")
    return parts


def _split_key(text, lineno):
    """'key: value' -> (key, value_text) or None if not a mapping entry."""
    if text[:1] in ("'", '"'):
        marks, open_ = _quoted(text)   # only the key's own string counts: a quote in the value is the value's
        if False not in marks:
            if open_:
                raise YAMLError(f"line {lineno}: unterminated key")
            return None
        end = marks.index(False) - 1
        key, rest = _scalar(text[:end + 1], lineno), text[end + 1:]
        if not rest.startswith(":"):
            return None
        return key, rest[1:]
    m = re.match(r"^([^:#'\"\[\]{},][^:#]*?)\s*:(\s+|$)(.*)$", text)
    if not m:
        return None
    return m.group(1), m.group(3)


def _unclosed(text, lineno):
    """How many brackets of the flow list or mapping that `text`'s value starts are still open at the line's end."""
    kv = None if text.startswith("- ") else _split_key(text, lineno)
    v = (kv[1] if kv else text[2:] if text.startswith("- ") else text).strip()
    if v[:1] not in ("[", "{"):
        return 0
    marks, open_ = _quoted(v)
    if open_:
        raise YAMLError(f"line {lineno}: a quoted string in a flow list ends on its line")
    return max(0, sum((c in "[{") - (c in "]}") for c, quoted in zip(v, marks) if not quoted))


def loads(text):
    text = text.removeprefix("\ufeff")
    lines, open_ = [], None   # open_: a line whose flow list or mapping the next lines continue, and its open depth
    for n, raw in enumerate(text.splitlines(), 1):
        if "\t" in raw[:len(raw) - len(raw.lstrip())] and open_ is None:
            raise YAMLError(f"line {n}: tabs are not allowed for indentation")
        s = _strip_comment(raw, open_[3] if open_ else 0)
        if open_ is not None:
            ind, s, n = open_[0], open_[1] + " " + s.strip(), open_[2]
        elif s.strip() in ("", "---"):
            continue
        else:
            ind, s = len(s) - len(s.lstrip()), s.strip()
        depth = _unclosed(s, n)
        open_ = (ind, s, n, depth) if depth else None
        if open_ is None:
            lines.append((ind, s, n))
    if open_ is not None:
        raise YAMLError(f"line {open_[2]}: unterminated flow list")
    if not lines:
        return None
    val, i = _block(lines, 0, lines[0][0])
    if i != len(lines):
        raise YAMLError(f"line {lines[i][2]}: unexpected indentation")
    return val


def _block(lines, i, indent):
    if lines[i][1].startswith("- ") or lines[i][1] == "-":
        return _list(lines, i, indent)
    return _map(lines, i, indent)


def _map(lines, i, indent):
    out = {}
    while i < len(lines):
        ind, text, n = lines[i]
        if ind < indent:
            break
        elif ind > indent:
            raise YAMLError(f"line {n}: unexpected indentation")
        if text.startswith("- "):
            break
        kv = _split_key(text, n)
        if kv is None:
            raise YAMLError(f"line {n}: expected 'key: value'")
        k, v = kv
        if k in out:
            raise YAMLError(f"line {n}: duplicate key {k!r}")
        i += 1
        if v.strip() == "":
            if i < len(lines) and (lines[i][0] > indent or (lines[i][0] == indent and lines[i][1].startswith("- "))):
                out[k], i = _block(lines, i, lines[i][0])
            else:
                out[k] = None
        else:
            out[k] = _scalar(v, n)
    return out, i


def _list(lines, i, indent):
    out = []
    while i < len(lines):
        ind, text, n = lines[i]
        if ind < indent or not (text.startswith("- ") or text == "-"):
            if ind > indent:
                raise YAMLError(f"line {n}: unexpected indentation")
            break
        if ind > indent:
            raise YAMLError(f"line {n}: unexpected indentation")
        rest = text[1:].strip()
        i += 1
        if rest == "":
            if i < len(lines) and lines[i][0] > indent:
                v, i = _block(lines, i, lines[i][0])
            else:
                v = None
            out.append(v)
            continue
        if rest == "-" or rest.startswith("- ") or _split_key(rest, n):
            # a list or mapping that starts on the "- " line: a block at the column it starts in
            lines[i - 1] = (ind + len(text) - len(rest), rest, n)
            v, i = _block(lines, i - 1, lines[i - 1][0])
        elif rest[0] not in "'\"[{" and re.search(r":(\s|$)", rest):   # a mapping whose key _split_key can't read
            raise YAMLError(f"line {n}: expected 'key: value'")
        else:
            v = _scalar(rest, n)
        out.append(v)
    return out, i


def load_any(text):
    """PyYAML's safe_load when installed, else this parser (and JSON, which is YAML too, for a JSON document)."""
    try:
        import yaml  # type: ignore
    except ImportError:
        text = text.removeprefix("\ufeff")
        if text.lstrip().startswith("{"):
            return json.loads(text)
        return loads(text)
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise YAMLError(str(e)) from e
