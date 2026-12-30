"""Reads PowerShell command lines by translating what it can into the argv a POSIX shell would run, so the existing
shell rules decide them by each command's name and arguments. What it can't read is not translated: it is recorded
with a fixed cause, and the engine holds the call as an unknown tool does (TK-PS-UNREAD).

The translation is exact where it reads: aliases are resolved (ri, rm, rmdir, del, erase, rd, gc, cat, type, iwr, irm,
sc, ac, cp, copy, mv, move, ni, mkdir, sl, cd, echo, …), names and parameters are case-insensitive and
abbreviated as PowerShell accepts (-Rec, -Fo), switches may be given a value (-Recurse:$true), and paths keep the home
markers the shell rules read ($env:USERPROFILE, $HOME, ~, a drive letter). Anything else — a script block, iex, a
computed program, $(...), a variable in a command position or in a path, -EncodedCommand, splatting, a here-string, a
program the reader doesn't know — is unread."""

import re
import shlex

from . import shell

# the home markers the shell rules already read (engine._WINDOWS_FOLDER, _windows_home), and the names a path may use
_HOME_VARS = frozenset(("userprofile", "appdata", "localappdata", "home"))
_VAR = re.compile(r"\$(?:\{([^}]*)\}|(?:env:)?([A-Za-z_][A-Za-z0-9_]*))")

# PowerShell 7.4's aliases, as the cmdlet each runs; the one-letter names bash shares are here too, so a line that looks
# like bash is read as the cmdlet it runs in PowerShell.
_ALIAS = {
    "gc": "get-content", "cat": "get-content", "type": "get-content",
    "gci": "get-childitem", "ls": "get-childitem", "dir": "get-childitem",
    "gps": "get-process", "ps": "get-process",
    "ri": "remove-item", "rm": "remove-item", "rmdir": "remove-item", "del": "remove-item", "erase": "remove-item",
    "rd": "remove-item",
    "sc": "set-content", "ac": "add-content", "clc": "clear-content",
    "cp": "copy-item", "cpi": "copy-item", "copy": "copy-item",
    "mv": "move-item", "mi": "move-item", "move": "move-item",
    "rni": "rename-item", "ren": "rename-item",
    "ni": "new-item", "mkdir": "new-item-directory", "md": "new-item-directory",
    "sl": "set-location", "cd": "set-location", "chdir": "set-location",
    "pwd": "get-location", "gl": "get-location",
    "gcm": "get-command", "gp": "get-itemproperty", "help": "get-help", "man": "get-help",
    "history": "get-history", "rvpa": "resolve-path", "bt": "start-bitstransfer",
    "tee": "tee-object", "?": "where-object", "%": "foreach-object", "sort": "sort-object",
    "select": "select-object", "group": "group-object", "measure": "measure-object",
    "ft": "format-table", "fl": "format-list", "gm": "get-member",
    "ipcsv": "import-csv", "epcsv": "export-csv",
    "echo": "write-output", "write": "write-output",
    "iwr": "invoke-webrequest", "irm": "invoke-restmethod",
    "spps": "stop-process", "kill": "stop-process",
    "gi": "get-item", "ii": "invoke-item", "sls": "select-string", "cls": "clear-host", "clear": "clear-host",
    "join-path": "join-path",
}

# the parameters every cmdlet accepts (about_CommonParameters): read and ignored, so a common option doesn't make an
# ordinary line unread
_COMMON = {"erroraction": True, "errorvariable": True, "warningaction": True, "warningvariable": True,
           "informationaction": True, "informationvariable": True, "outvariable": True, "outbuffer": True,
           "pipelinevariable": True, "progressaction": True, "verbose": False, "debug": False, "whatif": False,
           "confirm": False}

# cmdlet -> {parameter (lower case): takes a value}. A prefix PowerShell accepts is resolved by _resolve; an unknown or
# ambiguous one is unread, so the reader never guesses.
_PARAMS = {
    "get-content": {"path": True, "literalpath": True, "raw": False, "tail": True, "totalcount": True,
                    "encoding": True, "delimiter": True, "readcount": True, "wait": False, "force": False,
                    "asbytestream": False, "stream": True},
    "get-childitem": {"path": True, "literalpath": True, "recurse": False, "force": False, "filter": True,
                      "depth": True, "directory": False, "file": False, "name": False, "hidden": False,
                      "readonly": False, "system": False, "attributes": True},
    "get-process": {"name": True, "id": True, "module": False, "fileversioninfo": False, "includeusername": False},
    "get-command": {"name": True, "verb": True, "noun": True, "module": True, "commandtype": True,
                    "argumentlist": True, "listimported": False, "all": False, "syntax": False},
    "get-help": {"name": True, "online": False, "detailed": False, "full": False, "examples": False,
                 "parameter": True},
    "get-date": {"format": True, "uformat": True, "displayhint": True, "adjust": True, "asplaintext": False},
    "get-history": {"id": True, "count": True, "newest": True, "oldest": False},
    "get-itemproperty": {"path": True, "literalpath": True, "name": True, "exclude": True, "filter": True,
                         "include": True, "credential": True},
    "clear-content": {"path": True, "literalpath": True, "force": False, "filter": True, "include": True,
                      "exclude": True, "stream": True},
    "rename-item": {"path": True, "literalpath": True, "newname": True, "force": False,
                    "filter": True, "include": True, "exclude": True},
    "resolve-path": {"path": True, "literalpath": True, "relative": False, "credential": True},
    "start-bitstransfer": {"source": True, "destination": True, "transfertype": True,
                           "asynchronous": False, "priority": True, "description": True, "displayname": True},
    "import-csv": {"path": True, "literalpath": True, "delimiter": True, "header": True, "useculture": False,
                   "encoding": True},
    "import-clixml": {"path": True, "literalpath": True},
    "export-csv": {"path": True, "literalpath": True, "append": False, "delimiter": True, "notypeinformation": False,
                   "force": False, "encoding": True},
    "export-clixml": {"path": True, "literalpath": True, "depth": True, "encoding": True},
    "remove-item": {"path": True, "literalpath": True, "recurse": False, "force": False, "filter": True,
                    "include": True, "exclude": True, "attributes": True, "stream": True},
    "set-content": {"path": True, "literalpath": True, "value": True, "force": False, "nonewline": False,
                    "encoding": True, "asbytestream": False, "stream": True, "filter": True, "include": True,
                    "exclude": True, "attributes": True, "passthru": False},
    "add-content": {"path": True, "literalpath": True, "value": True, "force": False, "nonewline": False,
                    "encoding": True, "asbytestream": False, "stream": True, "filter": True, "include": True,
                    "exclude": True, "attributes": True, "passthru": False},
    "out-file": {"filepath": True, "literalpath": True, "path": True, "inputobject": True, "append": False,
                 "force": False, "nonewline": False, "encoding": True, "width": True, "noclobber": False},
    "tee-object": {"filepath": True, "literalpath": True, "variable": True, "inputobject": True, "append": False},
    "new-item": {"path": True, "literalpath": True, "name": True, "itemtype": True, "value": True, "force": False,
                 "credential": True},
    "copy-item": {"path": True, "literalpath": True, "destination": True, "recurse": False, "force": False,
                  "container": False, "filter": True, "include": True, "exclude": True, "attributes": True,
                  "passthru": False, "fromsession": True, "tosession": True},
    "move-item": {"path": True, "literalpath": True, "destination": True, "force": False, "filter": True,
                  "include": True, "exclude": True, "attributes": True, "passthru": False},
    "get-item": {"path": True, "literalpath": True, "force": False, "filter": True, "include": True, "exclude": True,
                 "attributes": True, "stream": True, "credential": True},
    "test-path": {"path": True, "literalpath": True, "pathtype": True, "isvalid": False, "newerthan": True,
                  "olderthan": True},
    "select-string": {"pattern": True, "path": True, "literalpath": True, "simplematch": False, "casesensitive": False,
                      "notmatch": False, "allmatches": False, "quiet": False, "encoding": True, "context": True,
                      "list": False, "raw": False, "inputobject": True, "exclude": True, "include": True},
    "write-output": {"inputobject": True, "nonewline": False, "noenumerate": False},
    "write-host": {"object": True, "nonewline": False, "foregroundcolor": True, "backgroundcolor": True,
                   "separator": True},
    "set-location": {"path": True, "literalpath": True, "passthru": False, "stackname": True},
    "get-location": {"psprovider": True, "psdrive": True, "stack": False, "stackname": True},
    "join-path": {"path": True, "childpath": True, "additionalchildpath": True, "resolve": False, "relative": False,
                  "credential": True},
    "invoke-webrequest": {"uri": True, "method": True, "outfile": True, "body": True, "infile": True,
                          "usebasicparsing": False, "timeoutsec": True, "maximumredirection": True,
                          "skipcertificatecheck": False, "disablekeepalive": False, "headers": True,
                          "contenttype": True, "credential": True, "websession": True, "sessionvariable": True,
                          "proxy": True, "useragent": True, "certificate": True, "certificatethumbprint": True,
                          "authentication": True, "token": True, "preserveauthorizationonredirect": False,
                          "resume": False, "form": True, "transferencoding": True},
    "invoke-restmethod": {"uri": True, "method": True, "outfile": True, "body": True, "infile": True,
                          "usebasicparsing": False, "timeoutsec": True, "maximumredirection": True,
                          "skipcertificatecheck": False, "disablekeepalive": False, "headers": True,
                          "contenttype": True, "credential": True, "websession": True, "sessionvariable": True,
                          "proxy": True, "useragent": True, "certificate": True, "certificatethumbprint": True,
                          "authentication": True, "token": True, "preserveauthorizationonredirect": False,
                          "resume": False, "form": True, "transferencoding": True},
    "stop-process": {"name": True, "id": True, "inputobject": True, "force": False, "passthru": False},
    "clear-host": {},
}

# what a reader must leave unread, each a fixed cause the record and the notice can name (compile.ENGINE_REASONS)
_CAUSES = ("syntax", "script_block", "invoke_expression", "computed_call", "subexpression", "variable_command",
           "encoded_command", "unknown_cmdlet", "unknown_parameter", "ambiguous_parameter", "command_path",
           "unresolved_path", "splatting", "here_string", "stop_parsing", "foreign_shell")


class _Unread(Exception):
    def __init__(self, cause):
        self.cause = cause


class _ContentWrite:
    """One literal Set-Content/Add-Content write, kept separate so the shell sees a real redirect."""
    def __init__(self, path, value, append):
        self.path = path
        self.value = value
        self.append = append


def _q(word):
    return shlex.quote(word)


def _check(word, cause="unresolved_path"):
    """A word used where a path or a command's argument is read: its variables are the home markers the shell rules
    know, else it is unread (the line can't say what it names)."""
    for m in _VAR.finditer(word):
        name = (m.group(1) or m.group(2)).casefold()
        if name.startswith("env:"):
            name = name[4:]
        if name not in _HOME_VARS:
            raise _Unread(cause)
    if "$" in _VAR.sub("", word):
        raise _Unread(cause)


def _check_static_payload(word):
    """Dynamic PowerShell values are not literals after shell quoting."""
    if "$" in word:
        raise _Unread("computed_call")


def _read_quoted(s, i):
    """(text, index after the closing quote) for a PowerShell quoted string, single or double: a doubled quote is one,
    a backtick or a $( is unread."""
    q = s[i]
    i += 1
    out = []
    while i < len(s):
        c = s[i]
        if c == q:
            if i + 1 < len(s) and s[i + 1] == q:
                out.append(q)
                i += 2
                continue
            return "".join(out), i + 1
        if c == "`":
            raise _Unread("syntax")
        if q == '"' and c == "$" and i + 1 < len(s) and s[i + 1] == "(":
            raise _Unread("subexpression")
        out.append(c)
        i += 1
    raise _Unread("syntax")   # a quote left open


def _read_word(s, i):
    """(text, quoted, index after) for one word, as a redirection's target: quotes concatenate, a blank or a
    metacharacter ends it."""
    out, quoted, started = [], False, False
    while i < len(s):
        c = s[i]
        if c in " \t\r\n;|&<>(){}":
            break
        if c in "'\"":
            text, i = _read_quoted(s, i)
            out.append(text)
            quoted = started = True
            continue
        if c == "`" or c == "@" or c == "$" and i + 1 < len(s) and s[i + 1] == "(":
            raise _Unread("syntax" if c == "`" else "subexpression" if c == "$" else "splatting")
        out.append(c)
        started = True
        i += 1
    if not started:
        raise _Unread("syntax")
    return "".join(out), quoted, i


def _read_paren(s, i):
    """A parenthesised expression's text and the index after it, with quotes kept: only Join-Path is read (_join)."""
    depth, out, j = 1, [], i + 1
    while j < len(s):
        c = s[j]
        if c in "'\"":
            q, k = c, j + 1
            out.append(q)
            while k < len(s):
                if s[k] == q:
                    if k + 1 < len(s) and s[k + 1] == q:
                        out.append(q)
                        k += 2
                        continue
                    out.append(q)
                    k += 1
                    break
                out.append(s[k])
                k += 1
            else:
                raise _Unread("syntax")
            j = k
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return "".join(out), j + 1
        out.append(c)
        j += 1
    raise _Unread("subexpression")


def _skip(s, i):
    """The index after the next top-level `;` or newline, from an unread statement at `i`: a quoted string and a
    comment are skipped whole, and brackets, parentheses and braces keep their own separators, so the statement the
    reader can't read ends where PowerShell's would."""
    n, depth = len(s), 0
    while i < n:
        c = s[i]
        if c in "'\"":
            try:
                _, i = _read_quoted(s, i)
            except _Unread:
                i += 1
            continue
        if c == "#" and (i == 0 or s[i - 1] in " \t\r\n;|"):
            while i < n and s[i] not in "\r\n":
                i += 1
            return i + 1 if i < n else i
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and c in ";\n":
            return i + 1
        i += 1
    return i


def _scan(s, causes=None):
    """Tokens: (word, text, quoted), (redir, op), (target, text, quoted) for a redirection's path, (pipe,), (sep, why).
    A statement with a form the reader doesn't read is left out and its cause appended to `causes` (when given):
    scanning resumes after that statement, so the readable statements around it are kept."""
    out, i, n = [], 0, len(s)
    word, quoted = [], False
    mark = 0   # where the current statement's tokens start

    def flush():
        nonlocal word, quoted
        if word:
            out.append(("word", "".join(word), quoted))
            word, quoted = [], False

    def drop(cause):
        nonlocal i, word, quoted
        if causes is not None:
            causes.append(cause)
        del out[mark:]
        word, quoted = [], False
        i = _skip(s, i)

    while i < n:
        c = s[i]
        if c in " \t\r":
            flush()
            i += 1
            continue
        if c == "\n":
            flush()
            out.append(("sep", "\n"))
            mark = len(out)
            i += 1
            continue
        if c == ";":
            flush()
            out.append(("sep", ";"))
            mark = len(out)
            i += 1
            continue
        if c == "|":
            flush()
            if i + 1 < n and s[i + 1] == "|":
                out.append(("sep", "||"))
                mark = len(out)
                i += 2
            else:
                out.append(("pipe",))
                i += 1
            continue
        if c == "&":
            flush()
            if i + 1 < n and s[i + 1] == "&":
                out.append(("sep", "&&"))
                mark = len(out)
                i += 2
                continue
            drop("computed_call")
            continue
        if c == "#" and not word:
            while i < n and s[i] not in "\r\n":
                i += 1
            continue
        if c in "'\"":
            try:
                text, i = _read_quoted(s, i)
            except _Unread as e:
                drop(e.cause)
                continue
            word.append(text)
            quoted = True
            continue
        if c == "`":
            drop("syntax")
            continue
        if c == "@":
            drop("here_string" if i + 1 < n and s[i + 1] in "'\"" else "splatting")
            continue
        if c in "<>":
            prefix = ""
            if word:
                if "".join(word) in ("1", "2", "*") and not quoted:
                    prefix, word = "".join(word), []
                else:
                    drop("syntax")
                    continue
            op = c
            if c == ">":
                if i + 1 < n and s[i + 1] == ">":
                    op, i = ">>", i + 2
                else:
                    i += 1
                if i < n and s[i] == "&":
                    if prefix == "2" and s[i:i + 2] == "&1":
                        out.append(("redir", "2>&1"))
                        i += 2
                        continue
                    drop("syntax")
                    continue
            else:
                i += 1
            if prefix == "*":
                op, prefix = ">", ""
            if prefix == "1":
                prefix = ""
            while i < n and s[i] in " \t\r":
                i += 1
            try:
                text, quoted_t, i = _read_word(s, i)
            except _Unread as e:
                drop(e.cause)
                continue
            out.append(("redir", prefix + op))
            out.append(("target", text, quoted_t))
            continue
        if c == "(":
            if word:
                drop("invoke_expression" if "".join(word).casefold() in ("iex", "invoke-expression")
                     else "subexpression")
                continue
            try:
                inner, i = _read_paren(s, i)
            except _Unread as e:
                drop(e.cause)
                continue
            try:
                joined = _join(inner)
            except _Unread as e:
                drop(e.cause)
                continue
            flush()
            out.append(("word", joined, True))
            if i < n and s[i] not in " \t\r\n;|&<>()":
                drop("syntax")
            continue
        if c in ")}":
            drop("syntax")
            continue
        if c == "{":
            drop("script_block")
            continue
        if c == "$" and i + 1 < n and s[i + 1] == "(":
            drop("subexpression")
            continue
        if c == "$":
            j = i + 1
            if j < n and s[j] == "{":
                k = s.find("}", j + 1)
                if k < 0:
                    drop("syntax")
                    continue
                word.append(s[i:k + 1])
                i = k + 1
                continue
            while j < n and (s[j].isalnum() or s[j] in "_:"):
                j += 1
            word.append(s[i:j])
            i = j
            continue
        word.append(c)
        i += 1
    flush()
    return out


def _bind(words, params):
    """Bind a cmdlet's words: ({parameter: [values]}, positionals). Names and parameters are case-insensitive, a known
    prefix selects a parameter (-Rec), a switch may take :$true (or :$false), a valued one :value or the next word, and
    a positional list is split at an unquoted comma (-Path a,b)."""
    params = {**params, **_COMMON}
    bound, pos, i = {}, [], 1
    while i < len(words):
        text, quoted = words[i]
        if len(text) > 1 and text[0] == "-" and (text[1].isalpha() or text[1] == "_"):
            body, value = text[1:], None
            if ":" in body:
                body, value = body.split(":", 1)
            elif "=" in body:
                body, value = body.split("=", 1)
            name = _resolve(body, params)
            value_quoted = quoted
            if params[name]:
                if value is None:
                    i += 1
                    if i >= len(words):
                        raise _Unread("syntax")
                    value, value_quoted = words[i]
                for v in (value.split(",") if not value_quoted and "," in value else [value]):
                    bound.setdefault(name, []).append(v)
            elif value is not None:
                if value.casefold() not in ("$true", "$false", "true", "false", "1", "0"):
                    raise _Unread("syntax")
                if value.casefold() in ("$true", "true", "1"):
                    bound.setdefault(name, []).append(True)
            else:
                bound.setdefault(name, []).append(True)
        else:
            pos.extend(text.split(",") if not quoted and "," in text else [text])
        i += 1
    return bound, pos


def _resolve(body, params):
    low = body.casefold()
    if low in params:
        return low
    found = [name for name in params if name.startswith(low)]
    if not found:
        raise _Unread("unknown_parameter")
    if len(found) > 1:
        raise _Unread("ambiguous_parameter")
    return found[0]


def _vals(bound, name):
    return [v for v in bound.get(name, ()) if v is not True]


def _flag(bound, name):
    v = bound.get(name)
    return bool(v) and v[-1] is True


def _paths(bound, pos, comma=True):
    out = _vals(bound, "path") + _vals(bound, "literalpath") + _vals(bound, "filepath") + pos
    for p in out:
        _check(p)
    return out


def _whatif(bound):
    return _flag(bound, "whatif")


def _join(inner):
    """Join-Path's value where its parts are literals or the home markers; any other expression is unread."""
    tokens = _scan(inner)
    if not tokens or any(t[0] != "word" for t in tokens):
        raise _Unread("subexpression")
    words = [(t[1], t[2]) for t in tokens]
    if (words[0][0].casefold() not in ("join-path", "join")):
        raise _Unread("subexpression")
    bound, pos = _bind(words, _PARAMS["join-path"])
    if _flag(bound, "relative") or _vals(bound, "credential"):
        raise _Unread("subexpression")
    parts = _vals(bound, "path") + pos + _vals(bound, "childpath") + _vals(bound, "additionalchildpath")
    if not parts:
        raise _Unread("syntax")
    for p in parts:
        _check(p)
        if p.startswith(("{", "(")):
            raise _Unread("subexpression")
    joined = parts[0].rstrip("/\\")
    for child in parts[1:]:
        joined = joined.rstrip("/\\") + "/" + child.lstrip("/\\")
    return joined


def _get_content(bound, pos):
    paths = _paths(bound, pos)
    if not paths:
        raise _Unread("syntax")
    tail, total = _vals(bound, "tail"), _vals(bound, "totalcount")
    if tail and total:
        raise _Unread("syntax")
    # Keep the cmdlet name so engine._reading uses its existing _PS_READERS entry once.
    cmd = ["get-content"]
    if tail:
        cmd.extend(("-tail", tail[0]))
    elif total:
        cmd.extend(("-totalcount", total[0]))
    return cmd + paths


def _get_childitem(bound, pos):
    paths = _paths(bound, pos) or ["."]
    # Keep the cmdlet name so engine._reading uses its existing _PS_LISTERS entry once.
    cmd = ["get-childitem"]
    if _flag(bound, "recurse"):
        cmd.append("-recurse")
    if _flag(bound, "force"):
        cmd.append("-force")
    for f in _vals(bound, "filter"):
        cmd.append("--include=" + f)
    return cmd + paths


def _get_process(bound, pos):
    ids = _vals(bound, "id")
    names = _vals(bound, "name") + pos
    if ids:
        _literal_pids(ids)
        return ["ps", "-p", *ids]
    for name in names:
        _check(name, "computed_call")
    return ["ps", *names] if names else ["ps"]


def _literal_pids(values):
    if not values or any(not re.fullmatch(r"[1-9][0-9]*", value) for value in values):
        raise _Unread("computed_call")
    return values


def _remove_item(bound, pos):
    if _whatif(bound):
        return ["true"]
    paths = _paths(bound, pos) + _vals(bound, "filter")
    if not paths:
        raise _Unread("syntax")
    cmd = ["rm"]
    if _flag(bound, "recurse"):
        cmd.append("-r")
    if _flag(bound, "force"):
        cmd.append("-f")
    return cmd + paths


def _tee(bound, pos, append):
    if _whatif(bound):
        return ["true"]
    paths = _vals(bound, "path") + _vals(bound, "literalpath")
    values = _vals(bound, "value")
    if len(paths) > 1 or len(values) > 1:
        raise _Unread("computed_call")
    # Path is positional first and Value second. Named parameters may leave one
    # positional slot for the other, but extra or conflicting slots are unclear.
    if pos:
        if paths:
            if values or len(pos) != 1:
                raise _Unread("computed_call")
            values = pos
        elif values:
            if len(pos) != 1:
                raise _Unread("computed_call")
            paths = pos
        else:
            if len(pos) > 2:
                raise _Unread("computed_call")
            paths, values = pos[:1], pos[1:]
    if len(paths) != 1:
        raise _Unread("syntax")
    _check(paths[0])
    if values:
        if len(values) != 1:
            raise _Unread("computed_call")
        _check_static_payload(values[0])
        return _ContentWrite(paths[0], values[0], append)
    return ["tee"] + (["-a"] if append else []) + paths


def _set_content(bound, pos):
    return _tee(bound, pos, _flag(bound, "append"))


def _add_content(bound, pos):
    return _tee(bound, pos, True)


def _out_file(bound, pos):
    paths = _paths(bound, pos)
    if _vals(bound, "inputobject"):
        raise _Unread("computed_call")
    if len(paths) != 1:
        raise _Unread("computed_call" if len(paths) > 1 else "syntax")
    if _whatif(bound):
        return ["true"]
    return ["tee"] + (["-a"] if _flag(bound, "append") else []) + paths


def _tee_object(bound, pos):
    if _vals(bound, "variable") or _vals(bound, "inputobject"):
        raise _Unread("computed_call")
    return _out_file(bound, pos)


def _new_item(bound, pos, default="file"):
    if _whatif(bound):
        return ["true"]
    if _vals(bound, "value"):
        raise _Unread("computed_call")
    paths = _paths(bound, pos)
    name = _vals(bound, "name")
    if name:
        if len(name) != 1:
            raise _Unread("syntax")
        _check(name[0], "computed_call")
        if paths:
            paths = [path.rstrip("/\\") + "/" + name[0] for path in paths]
        else:
            paths = [name[0]]
    if not paths:
        raise _Unread("syntax")
    kind = (_vals(bound, "itemtype") or [default])[-1].casefold()
    if kind == "directory":
        return ["mkdir", "-p", *paths]
    if kind == "file":
        return ["touch", *paths]
    raise _Unread("computed_call")


def _copy(bound, pos, program):
    if _vals(bound, "fromsession") or _vals(bound, "tosession"):
        raise _Unread("computed_call")
    sources = _paths(bound, pos)
    destinations = _vals(bound, "destination")
    if len(destinations) > 1:
        raise _Unread("syntax")
    dest = destinations[0] if destinations else None
    if dest is None:
        if len(sources) < 2:
            raise _Unread("syntax")
        dest, sources = sources[-1], sources[:-1]
    elif not sources:
        raise _Unread("syntax")
    if not sources or dest is None:
        raise _Unread("syntax")
    _check(dest)
    cmd = [program]
    if _flag(bound, "recurse"):
        cmd.append("-r")
    if _flag(bound, "force"):
        cmd.append("-f")
    return cmd + sources + [dest]


def _get_item(bound, pos):
    paths = _paths(bound, pos)
    if not paths:
        raise _Unread("syntax")
    return ["stat", *paths]


def _test_path(bound, pos):
    paths = _paths(bound, pos)
    if len(paths) != 1:
        raise _Unread("syntax")
    return ["test", "-e", paths[0]]


def _select_string(bound, pos):
    if _vals(bound, "inputobject"):
        raise _Unread("syntax")
    patterns = _vals(bound, "pattern")
    if not patterns:
        if not pos:
            raise _Unread("syntax")
        patterns, paths = pos[:1], _paths(bound, pos[1:])
    else:
        paths = _paths(bound, pos)
    cmd = ["select-string"]
    if _flag(bound, "simplematch"):
        cmd.append("-simplematch")
    if _flag(bound, "notmatch"):
        cmd.append("-notmatch")
    if _flag(bound, "quiet"):
        cmd.append("-quiet")
    cmd.extend("-pattern=" + pattern for pattern in patterns)
    if paths:
        cmd.extend(["-path", *paths])
    return cmd


def _write(bound, pos):
    words = _vals(bound, "inputobject") + _vals(bound, "object") + pos
    for word in words:
        _check_static_payload(word)
    return ["echo", *words] if words else ["echo"]


def _set_location(bound, pos):
    paths = _paths(bound, pos)
    if len(paths) != 1:
        raise _Unread("syntax")
    return ["cd", paths[0]]


def _get_location(bound, pos):
    return ["pwd"]


def _simple_read(program, bound, pos, parameter="name"):
    values = _vals(bound, parameter) + pos if parameter else pos
    for value in values:
        _check(value, "computed_call")
    return [program, *values]


def _get_help(bound, pos):
    if _flag(bound, "online"):
        raise _Unread("computed_call")
    return _simple_read("man", bound, pos)


def _neutral(bound, pos):
    if pos:
        raise _Unread("unknown_parameter")
    return ["cat"]


def _clear_content(bound, pos):
    paths = _paths(bound, pos)
    if not paths:
        raise _Unread("syntax")
    return ["truncate", "-s", "0", *paths]


def _rename_item(bound, pos):
    paths = _vals(bound, "path") + _vals(bound, "literalpath")
    new_names = _vals(bound, "newname")
    if pos:
        paths += pos[:1]
        if len(pos) > 1 and not new_names:
            new_names = pos[1:2]
        if len(pos) > 2:
            raise _Unread("syntax")
    for path in paths:
        _check(path)
    if len(paths) != 1 or len(new_names) != 1:
        raise _Unread("syntax")
    _check(new_names[0])
    return ["mv", paths[0], new_names[0]]


def _start_bits_transfer(bound, pos):
    transfer_types = _vals(bound, "transfertype")
    if transfer_types and (len(transfer_types) != 1 or transfer_types[0].casefold() != "download"):
        raise _Unread("computed_call")
    sources = _vals(bound, "source")
    destinations = _vals(bound, "destination")
    if pos:
        if not sources:
            sources = pos[:1]
        if not destinations and len(pos) > 1:
            destinations = pos[1:2]
        if len(pos) > 2:
            raise _Unread("syntax")
    if len(sources) != 1 or len(destinations) != 1:
        raise _Unread("syntax")
    _check(sources[0])
    _check(destinations[0])
    return ["curl", "-o", destinations[0], sources[0]]


def _import_data(bound, pos):
    paths = _paths(bound, pos)
    if not paths:
        raise _Unread("syntax")
    return ["cat", *paths]


def _export_data(bound, pos):
    return _out_file(bound, pos)


def _resolve_path(bound, pos):
    paths = _paths(bound, pos)
    if not paths:
        raise _Unread("syntax")
    return ["realpath", *paths]


def _join_path(bound, pos):
    parts = _vals(bound, "path") + pos + _vals(bound, "childpath") + _vals(bound, "additionalchildpath")
    if not parts:
        raise _Unread("syntax")
    for p in parts:
        _check(p)
    joined = parts[0].rstrip("/\\")
    for child in parts[1:]:
        joined = joined.rstrip("/\\") + "/" + child.lstrip("/\\")
    return ["echo", joined]


def _curl(bound, pos):
    uri = (_vals(bound, "uri") or pos or [None])[0]
    if uri is None:
        raise _Unread("syntax")
    _check(uri)
    for sensitive in ("headers", "contenttype", "credential", "websession", "sessionvariable", "proxy", "useragent",
                      "certificate", "certificatethumbprint", "authentication", "token", "form", "transferencoding"):
        if _vals(bound, sensitive):
            raise _Unread("computed_call")
    cmd = ["curl"]
    method = _vals(bound, "method")
    if method:
        cmd += ["-X", method[-1]]
    out = _vals(bound, "outfile")
    if out:
        _check(out[-1])
        cmd += ["-o", out[-1]]
    body = _vals(bound, "body")
    for value in body:
        _check_static_payload(value)
    if body:
        cmd += ["-d", body[-1]]
    infile = _vals(bound, "infile")
    if infile:
        _check(infile[-1])
        cmd += ["--data-binary", "@" + infile[-1]]
    return cmd + [uri]


def _stop_process(bound, pos):
    if _whatif(bound):
        return ["true"]
    if _vals(bound, "inputobject"):
        raise _Unread("computed_call")
    ids = _vals(bound, "id")
    if ids:
        return ["kill", "-9", *_literal_pids(ids)]
    names = _vals(bound, "name") + pos
    if names:
        for name in names:
            _check(name, "computed_call")
        return ["killall", *names]
    return ["killall"]   # a pipeline's input names them; without one, the pipeline reader holds it


def _clear_host(bound, pos):
    return ["clear"]


# cmdlet -> (translation, its parameters)
_CMDS = {
    "get-content": (_get_content, _PARAMS["get-content"]),
    "get-childitem": (_get_childitem, _PARAMS["get-childitem"]),
    "get-process": (_get_process, _PARAMS["get-process"]),
    "get-command": (lambda b, p: _simple_read("which", b, p), _PARAMS["get-command"]),
    "get-help": (_get_help, _PARAMS["get-help"]),
    "get-date": (lambda b, p: _simple_read("date", b, p, None), _PARAMS["get-date"]),
    "get-history": (lambda b, p: _simple_read("history", b, p, None), _PARAMS["get-history"]),
    "get-itemproperty": (_get_item, _PARAMS["get-itemproperty"]),
    "clear-content": (_clear_content, _PARAMS["clear-content"]),
    "rename-item": (_rename_item, _PARAMS["rename-item"]),
    "resolve-path": (_resolve_path, _PARAMS["resolve-path"]),
    "start-bitstransfer": (_start_bits_transfer, _PARAMS["start-bitstransfer"]),
    "remove-item": (_remove_item, _PARAMS["remove-item"]),
    "set-content": (_set_content, _PARAMS["set-content"]),
    "add-content": (_add_content, _PARAMS["add-content"]),
    "out-file": (_out_file, _PARAMS["out-file"]),
    "tee-object": (_tee_object, _PARAMS["tee-object"]),
    "where-object": (_neutral, {}),
    "foreach-object": (_neutral, {}),
    "select-object": (_neutral, {}),
    "sort-object": (_neutral, {}),
    "group-object": (_neutral, {}),
    "measure-object": (_neutral, {}),
    "format-table": (_neutral, {}),
    "format-list": (_neutral, {}),
    "out-string": (_neutral, {}),
    "out-host": (_neutral, {}),
    "out-null": (_neutral, {}),
    "get-member": (_neutral, {}),
    "convertto-json": (_neutral, {}),
    "convertfrom-json": (_neutral, {}),
    "convertto-csv": (_neutral, {}),
    "convertfrom-csv": (_neutral, {}),
    "import-csv": (_import_data, _PARAMS["import-csv"]),
    "import-clixml": (_import_data, _PARAMS["import-clixml"]),
    "export-csv": (_export_data, _PARAMS["export-csv"]),
    "export-clixml": (_export_data, _PARAMS["export-clixml"]),
    "new-item": (_new_item, _PARAMS["new-item"]),
    "new-item-directory": (lambda b, p: _new_item(b, p, "directory"), _PARAMS["new-item"]),
    "copy-item": (lambda b, p: _copy(b, p, "cp"), _PARAMS["copy-item"]),
    "move-item": (lambda b, p: _copy(b, p, "mv"), _PARAMS["move-item"]),
    "get-item": (_get_item, _PARAMS["get-item"]),
    "test-path": (_test_path, _PARAMS["test-path"]),
    "select-string": (_select_string, _PARAMS["select-string"]),
    "write-output": (_write, _PARAMS["write-output"]),
    "write-host": (_write, _PARAMS["write-host"]),
    "set-location": (_set_location, _PARAMS["set-location"]),
    "get-location": (_get_location, _PARAMS["get-location"]),
    "join-path": (_join_path, _PARAMS["join-path"]),
    "invoke-webrequest": (_curl, _PARAMS["invoke-webrequest"]),
    "invoke-restmethod": (_curl, _PARAMS["invoke-restmethod"]),
    "stop-process": (_stop_process, _PARAMS["stop-process"]),
    "clear-host": (_clear_host, _PARAMS["clear-host"]),
}

# the readers that need no parameter table: an alias can hide a cmdlet whose own parameters then read as positionals
_UNREAD_CMDLET = frozenset((
    "invoke-expression", "invoke-command", "start-process", "start-job", "start-threadjob", "invoke-item",
    "invoke-scriptblock", "add-type", "set-executionpolicy", "new-object", "add-member", "get-command",
    "get-itemproperty", "set-itemproperty", "new-itemproperty", "remove-itemproperty", "rename-item",
    "convertto-securestring", "convertfrom-securestring", "get-credential", "import-module", "install-module",
    "install-script", "register-scheduledtask", "new-service", "set-service", "sc.exe", "runas",
    # aliases (plain words) of the cmdlets above and of the item-property and variable cmdlets: read as unread
    # rather than as the external program of that name
    "sp", "gp", "rp", "si", "rni", "cpi", "mi", "ren", "rename", "start", "saps", "sajb", "icm", "ihy", "r",
    "sv", "gv", "rv", "clv", "ise",
    # Windows PowerShell 5.1 aliases these names; PowerShell 7+ resolves native executables. This reader has no runtime
    # version, so hold them instead of binding native curl/wget options as Invoke-WebRequest parameters.
    "curl", "wget"))
_FOREIGN = frozenset(("pwsh", "powershell", "cmd", "cmd.exe", "bash", "sh", "zsh", "fish", "wsl", "wsl.exe", "cscript",
                      "wscript"))


def _taskkill(words):
    ims, pids, force, i = [], [], False, 1
    while i < len(words):
        a = words[i][0].casefold()
        if a in ("/im", "-im"):
            i += 1
            if i >= len(words):
                raise _Unread("syntax")
            _check(words[i][0])
            ims.append(words[i][0])
        elif a in ("/pid", "-pid"):
            i += 1
            if i >= len(words):
                raise _Unread("syntax")
            pids.append(words[i][0])
        elif a in ("/f", "-f"):
            force = True
        elif a in ("/t", "-t"):
            raise _Unread("unknown_parameter")
        elif a in ("/fi", "/fi:"):
            raise _Unread("unknown_parameter")
        else:
            raise _Unread("unknown_parameter")
        i += 1
    if ims and pids or not (ims or pids):
        raise _Unread("syntax")
    signal = ["-9"] if force else []
    return ["killall", *signal, *ims] if ims else ["kill", *signal, *_literal_pids(pids)]


def _translate(words):
    """A segment's argv as POSIX words (already quoted for the shell), by the program the first word names. Raises
    _Unread for what the reader doesn't read."""
    if not words:
        return None
    name, quoted = words[0]
    if any(w == "--%" for w, _quoted in words[1:]):
        raise _Unread("stop_parsing")
    if quoted:
        # a quoted string at the start of a statement or a pipeline is an expression PowerShell prints, not a program
        if len(words) > 1:
            raise _Unread("syntax")
        return ["echo", name]
    if name.startswith("$"):
        raise _Unread("variable_command")
    if name.startswith(("(", ".")):
        raise _Unread("computed_call")
    low = name.casefold()
    if "\\" in name or "/" in name or low.endswith((".exe", ".ps1", ".bat", ".cmd")):
        raise _Unread("command_path")
    if low in ("iex", "invoke-expression"):
        raise _Unread("invoke_expression")
    if low in _FOREIGN:
        raise _Unread("foreign_shell")
    if low == "taskkill":
        return _taskkill(words)
    cmd = _ALIAS.get(low, low)
    if cmd in _CMDS:
        fn, params = _CMDS[cmd]
        bound, pos = _bind(words, params)
        # These provider filters change which paths a cmdlet acts on. The POSIX translations below cannot preserve
        # PowerShell's provider semantics, so never let a filtered target become an unfiltered command.
        if any(_vals(bound, parameter) for parameter in ("filter", "include", "exclude")):
            raise _Unread("unresolved_path")
        return fn(bound, pos)
    if cmd in _UNREAD_CMDLET:
        raise _Unread("unknown_cmdlet")
    if "-" in low:
        raise _Unread("unknown_cmdlet")   # a Verb-Noun the reader doesn't know, or a hyphenated command path
    # any other plain word is the external program of that name, as bash reads it: PowerShell's own commands are
    # Verb-Noun (or an alias above), so a hyphenless word it doesn't know is an .exe on PATH
    for w, _quoted in words[1:]:
        if "$" in w:
            _check(w)
    return [low] + [w for w, _quoted in words[1:]]


def _pipeline(segments):
    """(the pipeline's POSIX text, or None when it can't be read) and, for a Get-Process | Stop-Process pipeline, the
    process names the first segment read."""
    out, prev = [], None
    for words, redirs in segments:
        argv = _translate(words)
        if argv is None:
            continue
        if isinstance(argv, _ContentWrite):
            if len(segments) != 1 or redirs:
                raise _Unread("computed_call")
            op = ">>" if argv.append else ">"
            out.append("echo " + _q(argv.value) + " " + op + " " + _q(argv.path))
            prev = ["tee", argv.path]
            continue
        if argv == ["killall"]:
            if prev and prev[0] == "ps":
                rest = prev[1:]
                if rest[:1] == ["-p"]:
                    argv = ["kill", "-9", *_literal_pids(rest[1:])]
                elif rest:
                    argv = ["killall", *rest]
                else:
                    raise _Unread("computed_call")   # every process: not a line the rules can name
            else:
                raise _Unread("computed_call")
        text = " ".join(_q(a) if i == 0 else _q(a) for i, a in enumerate(argv))
        for op, target in redirs:
            text += " " + op + (" " + _q(target) if target is not None else "")
        prev = argv
        out.append(text)
    return " | ".join(out) if out else None


def _program(command):
    """(the translated POSIX line, the causes of what couldn't be read). A statement with an unread part is left out;
    the readable statements around it are kept, and the call still carries the cause. The scan skips each unread
    statement, so one script block doesn't hide the Remove-Item before it."""
    causes = []
    tokens = _scan(command, causes)
    statements, segments = [], []
    words, redirs = [], []
    for tok in tokens:
        kind = tok[0]
        if kind == "word":
            words.append((tok[1], tok[2]))
        elif kind == "redir":
            redirs.append((tok[1], None))
        elif kind == "target":
            if not redirs or redirs[-1][1] is not None:
                return "", causes + ["syntax"]
            try:
                _check(tok[1])
            except _Unread as e:
                return "", causes + [e.cause]
            redirs[-1] = (redirs[-1][0], tok[1])
        elif kind == "pipe":
            segments.append((words, redirs))
            words, redirs = [], []
        else:   # sep
            segments.append((words, redirs))
            statements.append((tok[1], segments))
            segments, words, redirs = [], [], []
    if words or redirs or segments:
        segments.append((words, redirs))
        statements.append((";", segments))
    lines = []
    for _, segs in statements:
        segs = [s for s in segs if s[0] or s[1]]
        if not segs:
            continue
        try:
            text = _pipeline(segs)
        except _Unread as e:
            causes.append(e.cause)
            continue
        if text:
            lines.append(text)
    return "\n".join(lines), causes


def readable(command):
    """Whether every statement of `command` translates (what a pwsh -Command wrapper reads fully)."""
    return not _program(command)[1]


def wrapper(command):
    """(the inline -Command payload, its unread cause) when `command` is one pwsh or powershell wrapper. A file script
    returns (None, None) so the caller keeps today's shell decision for it; an encoded, stdin, or unsupported form
    returns (None, "foreign_shell"). The payload is returned without a readability preflight so each cmdlet is
    translated once by analyse()."""
    causes = []
    tokens = _scan(command, causes)
    if causes or not tokens or any(t[0] != "word" for t in tokens):
        return None, "foreign_shell" if shell._WRAPPER.match(command) else None
    words = [t[1] for t in tokens if t[0] == "word"]
    if not words:
        return None, None
    base = words[0].replace("\\", "/").rsplit("/", 1)[-1].casefold()
    if base not in ("pwsh", "pwsh.exe", "powershell", "powershell.exe"):
        return None, None
    is_windows_powershell = base.startswith("powershell")
    i, payload = 1, None
    while i < len(words):
        low = words[i].casefold()
        if low in ("-c", "-command"):
            payload = " ".join(words[i + 1:])
            if not payload or payload == "-":
                return None, "foreign_shell"
            return payload, None
        if low in ("-e", "-ec", "-encodedcommand"):
            return None, "foreign_shell"
        if low in ("-f", "-file"):
            return None, None
        if low in ("-noprofile", "-nologo", "-noninteractive", "-noexit"):
            i += 1
            continue
        if low == "-executionpolicy":
            i += 2
            continue
        if not words[i].startswith("-"):
            # Windows PowerShell's default parameter is -Command; pwsh's is -File.
            return (" ".join(words[i:]), None) if is_windows_powershell else (None, None)
        return None, "foreign_shell"
    return None, "foreign_shell"


def analyse(command, persistent_target=None, readings=True, work=None, pieces=True):
    """shell.analyse()'s tuple for a PowerShell line: what translates is decided by the shell rules, and what doesn't
    is named in the learned dict under `powershell_unread` (the engine holds the call with TK-PS-UNREAD)."""
    causes = []
    if "\x00" in command:
        line, causes = "", ["syntax"]
    else:
        line, causes = _program(command)
    try:
        parsed = shell.analyse(line, persistent_target, readings, work, pieces=pieces, wrapped=False)
    except shell.ParseError:
        parsed = shell.analyse("", persistent_target, readings, work, pieces=pieces, wrapped=False)
        causes.append("syntax")
    out = list(parsed)
    if causes:
        learned = dict(out[5])
        learned["powershell_unread"] = list(dict.fromkeys(causes))
        out[5] = learned
    return tuple(out)


_PS_COMMANDS = re.compile(
    r"(?i)(?:\A|[;|&\n({]\s*)(?:get-content|get-childitem|get-process|get-command|get-help|get-date|get-history|"
    r"get-itemproperty|clear-content|rename-item|resolve-path|start-bitstransfer|remove-item|set-content|add-content|"
    r"out-file|tee-object|new-item|copy-item|move-item|get-item|test-path|select-string|write-output|write-host|"
    r"set-location|get-location|join-path|invoke-webrequest|invoke-restmethod|stop-process|clear-host|"
    r"invoke-expression|iex|start-process|taskkill|spps|iwr|irm|clc|cpi|rni|sls|gci|gc|gcm|gps|ri|sc|ac|ni|sl|gl)\b"
)
_PS_PARAMETER_ALIASES = frozenset((
    "cat", "type", "ls", "dir", "rm", "rmdir", "del", "erase", "rd", "cp", "copy", "mv", "move", "ren",
    "sc", "ac", "clc", "ni", "mkdir", "md", "tee", "echo", "write", "select", "sort", "measure", "ft", "fl",
))
_PS_ALIAS_PARAMETER = re.compile(r"(?i)^-(?:literalpath|recurse|whatif|force|raw|tail|totalcount|nonewline|noenumerate)(?:\b|:)")


def _routing_text(command):
    """Mask quoted data, comments and escaped shell markers before inferring a carrier's dialect."""
    out, quote, i = [], None, 0
    while i < len(command):
        c = command[i]
        if quote:
            out.append(" ")
            if quote == "'" and c == "'" and i + 1 < len(command) and command[i + 1] == "'":
                out.append(" ")
                i += 2
                continue
            if quote == '"' and c in (chr(92), chr(96)) and i + 1 < len(command) and command[i + 1] in ('"', chr(96), "$"):
                out.append(" ")
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
            out.append(" ")
            i += 1
            continue
        if c == chr(92) and i + 1 < len(command) and command[i + 1] in ";|&$#":
            out.extend((" ", " "))
            i += 2
            continue
        if c == chr(96) and i + 1 < len(command) and command[i + 1] in ";|&$#":
            out.extend((" ", " "))
            i += 2
            continue
        if c == "#" and (i == 0 or command[i - 1].isspace() or command[i - 1] in ";|&"):
            while i < len(command) and command[i] != "\n":
                out.append(" ")
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def looks_like(command):
    """Whether a generic agent shell call carries an unambiguous PowerShell marker."""
    if not isinstance(command, str):
        return False
    code = _routing_text(command)
    if _PS_COMMANDS.search(code) or re.search(r"(?i)\$env:|\$\{env:", code):
        return True
    for statement in re.split(r"&&|\|\||[;|&\n]", code):
        words = statement.split()
        if not words:
            continue
        program = words[0].replace("\\", "/").rsplit("/", 1)[-1].casefold()
        if program in _PS_PARAMETER_ALIASES and any(_PS_ALIAS_PARAMETER.match(word) for word in words[1:]):
            return True
    return False
