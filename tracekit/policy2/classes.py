"""Signer-side field extractors (design §4.3): the fields a class rule matches, computed from the raw args.

The tool's class comes from the policy's `tools` map, never from the caller. A shell command's argv[] comes from
shell.py in the engine. Fields that need signer state (payment.new_payee) are not extracted yet.
"""
import fnmatch
import functools
import ipaddress
import posixpath
import re
import shlex
import unicodedata
from urllib.parse import unquote, urlsplit

from tracekit.format.canon import canonical, event_hash

SHELL_KEYS = ("command", "cmd", "commands")
# a shell tool's own working directory, in any case: Gemini CLI's and Qwen Code's dir_path (directory in older
# releases), Cursor's working_directory, Codex's and OpenCode's workdir, agy's Cwd, Crush's working_dir, and the
# spellings MCP shell servers use (workingDirectory, dir, cd)
WORKDIR_KEYS = ("dir_path", "directory", "working_directory", "workdir", "cwd", "working_dir", "workingdirectory", "dir",
                "cd")
# a shell tool's own environment for its command, in any case (OpenAI Agents' LocalShellTool and Codex's exec: `env`)
ENV_KEYS = ("env",)
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


UNREAD = object()   # workdir's, environment's and in_workdir's: a working directory or environment no one reading places


def workdir(args):
    """The working directory a shell call's arguments name (WORKDIR_KEYS, in any case): None for none (or an empty
    one); UNREAD for more than one (each key, any case, counts) or one that isn't text."""
    named = [v for k, v in args.items() if isinstance(k, str) and k.casefold() in WORKDIR_KEYS and v is not None]
    if not named or named == [""]:
        return None
    return named[0] if len(named) == 1 and isinstance(named[0], str) else UNREAD


def environment(args):
    """The line a shell call's own environment (ENV_KEYS, in any case) makes before its command: `export NAME=value
    …; `, so the line is read with what it sets (BASH_ENV, HOME, PATH, LD_PRELOAD); None for none (or an empty one);
    UNREAD for more than one, or one that isn't a mapping of variable names to text (a name bash can't export, such as
    a function's BASH_FUNC_x%%, among them)."""
    named = [v for k, v in args.items() if isinstance(k, str) and k.casefold() in ENV_KEYS and v is not None]
    if not named or named == [{}]:
        return None
    if len(named) > 1 or not isinstance(named[0], dict) or not all(
            isinstance(k, str) and _ENV_NAME.fullmatch(k) and isinstance(v, str) for k, v in named[0].items()):
        return UNREAD
    return "export " + " ".join(f"{k}={shlex.quote(v)}" for k, v in named[0].items()) + "; "


def in_workdir(args):
    """A shell call's arguments as run in the working directory and environment they name (workdir, environment),
    each reading of it: the command as `export NAME=value …; cd <dir> && <command>` (an argv as the line it is), so a
    relative path it names is read in that folder and the line with what the environment sets; a `commands` list both
    as one shell runs it there (the prefix before its lines joined, where a `cd` in one moves the next) and as each
    entry run in a shell of its own (the prefix before each). The command field is the one the engine reads: the
    first that isn't None. None for a call that names neither, or has no command; UNREAD for one whose working
    directory or environment can't be placed."""
    d, env = workdir(args), environment(args)
    if d is UNREAD or env is UNREAD:
        return UNREAD
    if d is None and env is None:
        return None
    key = next((k for k in SHELL_KEYS if args.get(k) is not None), None)
    command, cd = args.get(key), (env or "") + ("" if d is None else f"cd {shlex.quote(d)} && ")
    rest = {k: v for k, v in args.items() if k != key}
    if isinstance(command, list) and command and all(isinstance(w, str) for w in command):
        return [{**rest, "command": cd + "\n".join(command)}, {**rest, "commands": [cd + w for w in command]}] \
            if key == "commands" else [{**rest, "command": cd + shlex.join(command)}]
    return [{**rest, "command": cd + command}] if isinstance(command, str) else None


PATH_KEYS = ("file_path", "notebook_path", "path", "relative_path", "pathInProject")   # serena's, JetBrains'
BODY_KEYS = ("body", "data", "json", "files", "form", "content")   # an http call with one of these sends data
# what a call that only reads the public web may carry besides its URL (WebFetch's prompt, WebSearch's query and domain
# filters): nothing that authenticates, sends a body or adds to the query (public_read)
PUBLIC_READ_KEYS = frozenset(("url", "method", "prompt", "query", "allowed_domains", "blocked_domains", "timeout"))
# tools of the harnesses Tracekit hooks whose result holds what another process, agent or the machine read, mapped in
# no pack (a run's public context refuses them by name: 12-07 review); and the MCP filesystem server's readers
HARNESS_READERS = frozenset(("LS", "NotebookRead", "BashOutput", "TaskOutput", "TaskGet", "Agent", "Task", "Skill",
                             "SlashCommand", "REPL", "LSP", "ReadMcpResourceTool", "ListMcpResourcesTool",
                             "read_text_file", "read_media_file", "read_multiple_files", "list_directory",
                             "list_directory_with_sizes", "directory_tree", "search_files", "get_file_info",
                             "list_allowed_directories", "ReadNotifications", "StructuredOutput", "TaskList"))
HARNESS_READERS_FOLDED = frozenset(n.casefold() for n in HARNESS_READERS)
_URL_KEYS = frozenset(("url", "uri", "urls", "endpoint", "href", "link", "base_url"))
# keys at any depth that name a file, a directory or a credential (the signer's file tools' spellings); a generic word
# (source, target, to) is left to the value checks below, since an app's own ids travel under it
_PRIVATE_KEYS = frozenset((*PATH_KEYS, "paths", "filePath", "filename", "file", "file_name", "files", "dir",
                           "directory", "folder", "cwd", "workdir", "source_path", "destination_path", "sourcePath",
                           "destinationPath", "headers", "cookies", "cookie", "auth", "authorization", "credentials",
                           "api_key", "password"))
# a URL anywhere in a text: a scheme of up to 32 characters, not inside a longer word (linear on long runs of letters
# and digits: 12-07 review), then / or \
_SCHEMED = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}:[/\\][^\s'\"<>`]*")
# and the common schemes wherever they start, even glued to a longer word (linear: a fixed start)
_KNOWN_SCHEMED = re.compile(r"(?i)(?:https?|wss?|ftp|file|smb):[/\\][^\s'\"<>`]*")
# absolute, home (~/ or ~user/, not "~1/3"), dot-relative, UNC, a drive
_LOCAL_PATH = re.compile(r"\s*(?:/|~(?:[A-Za-z_][\w.-]*)?[/\\]|\.{1,2}[/\\]|\\\\|[A-Za-z]:[/\\])")
_HTTP = re.compile(r"\s*[Hh][Tt][Tt][Pp][Ss]?:")


def private_args(args):
    """Whether a named tool's arguments could make it read the machine or an account, whatever its class (12-07
    reviews): at any depth, a key that names a file, a directory or a credential (_PRIVATE_KEYS), a text that is a
    local path, or a URL that isn't an explicit http(s) one a public read takes (public_read), under a URL key or
    anywhere in a text. A tool can still read what its arguments don't show; that rests on the app's word (limits.md)."""
    if not isinstance(args, dict):
        return True
    keys, texts, urls, todo = set(), [], [], [args]
    while todo:
        v = todo.pop()
        if isinstance(v, str):
            texts.append(v)
        elif isinstance(v, dict):
            keys.update(map(str, v))
            urls += [u for k, x in v.items() if k in _URL_KEYS for u in (x if isinstance(x, list) else [x])
                     if u is not None]
            todo.extend(v.values())
        elif isinstance(v, list):
            todo.extend(v)
    urls += [m.group(0) for t in texts for p in (_SCHEMED, _KNOWN_SCHEMED) for m in p.finditer(t)]
    return bool(keys & _PRIVATE_KEYS) or any(_LOCAL_PATH.match(t) for t in texts) or any(
        not (isinstance(u, str) and _HTTP.match(u) and public_read("http", {"url": u})) for u in urls)


# a name only a private network resolves: TK-N003's pattern in the server-net pack and TK-B003's in the browser pack
# (a test keeps the three equal)
_INTERNAL_NAME = re.compile(r"(localhost|[^.:\[]+|kubernetes\.default|.*?\.(localhost|localdomain|internal|local|lan|corp"
                            r"|intranet|svc|home\.arpa))\.?")
# Browser Use actions that send data to the page they run on
TYPING = ("input", "upload_file", "send_keys", "select_dropdown")
NAVIGATE = ("navigate", "go_to_url")   # Browser Use actions that load a URL: a query string in it is data sent to its host
RECIPIENT_KEYS = ("to", "cc", "bcc", "recipients")
PAYEE_KEYS = ("payee", "to", "recipient", "destination", "account", "account_number", "iban")
FS_OPS = {"Write": "write", "Edit": "edit", "MultiEdit": "edit", "NotebookEdit": "edit", "Read": "read",
          "Grep": "read", "Glob": "read"}

# The LangChain adapter uses these names for Deep Agents tools whose implementation it recognizes.
# Keep the framework name in the record so the signer can reconcile it against the model's tool call.
DEEP_AGENTS_TOOLS = {"deepagents:ls": "LS", "deepagents:read_file": "Read", "deepagents:write_file": "Write",
                    "deepagents:edit_file": "Edit", "deepagents:glob": "Glob", "deepagents:grep": "Grep",
                    "deepagents:execute": "Bash"}


def tool_class(tools, tool):
    """The class `tools` (a policy's `tools:` map) gives `tool`: its name, else the most specific glob, else "unknown"."""
    tool = DEEP_AGENTS_TOOLS.get(tool, tool)
    if tool in tools:
        return tools[tool]
    # the most specific glob wins (most characters that are not * or ?), so mcp:postgres/* beats mcp:*/*
    hits = sorted((-len(pat.replace("*", "").replace("?", "")), pat) for pat in tools if fnmatch.fnmatchcase(tool, pat))
    return tools[hits[0][1]] if hits else "unknown"


_CI_WORKFLOW = re.compile(r"(?:^|/)(?:\.github/(?:workflows/[^/].*|actions/(?:[^/]+/)+action\.ya?ml)|"
                          r"\.gitlab-ci\.yml|\.circleci/config\.yml|azure-pipelines\.ya?ml|jenkinsfile)$")
# A GitHub commit SHA is public build metadata, even when a notification includes it in a request body, unless the
# text names GITHUB_SHA other than as `$GITHUB_SHA` or `${GITHUB_SHA…}` (`GITHUB_SHA=$TOKEN`, an `env:` key): then
# it is read as any other variable.
_CI_PUBLIC_SHA = re.compile(r"(\$\{?)?\bGITHUB_SHA\b")
# a skill OpenHands loads, whose invoke_skill runs each !`cmd` in it with shell=True (openhands-sdk skills/execute.py):
# any .md under a project's or the home folder's .agents/skills/, at any depth, and an instruction file it loads as a
# skill, by its whole name in lower case (openhands-sdk 1.63.1: Skill.PATH_TO_THIRD_PARTY_SKILL_NAME in skills/skill.py,
# matched with name.lower() by find_third_party_files in skills/utils.py). It runs them from the working folder and
# the repository root; ones in folders below (find_nested_third_party_files) are path rules it shows but doesn't run.
# The signer can't tell which folder is which, so such a name is read in any folder
_AGENT_SKILL = re.compile(
    r"(?:^|/)(?:\.agents/skills/(?:[^/]+/)*[^/]+\.md|(?:agents|agent|claude|gemini)\.md|\.cursorrules)$")


def _texts(value):
    """Every string in a JSON value, at any depth."""
    out, todo = [], [value]
    while todo:
        v = todo.pop()
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, (dict, list)):
            todo.extend(v.values() if isinstance(v, dict) else v)
    return out


def first(args, *keys):
    return next((args[k] for k in keys if args.get(k) is not None), None)


def fs_path(raw):
    """The path a rule matches. A `\\` is a `/` (the agent may run on Windows: C:\\x is C:/x). An absolute path (/x or
    C:/x) without `..` is normalised; a relative path, or one with a `..` that a symlink could redirect, is
    unverifiable, so only its certain suffix (after the last `..`) is matched."""
    raw = raw.replace("\\", "/")
    parts = raw.split("/")
    if (raw.startswith("/") or re.match(r"[A-Za-z]:/", raw)) and ".." not in parts:
        return posixpath.normpath(raw)
    tail = parts[len(parts) - parts[::-1].index(".."):] if ".." in parts else parts
    return "/".join(p for p in tail if p not in ("", "."))


def _forms(raw):
    forms = [fs_path(raw)]
    if ".." in raw.replace("\\", "/").split("/"):
        forms.append(posixpath.normpath(raw.replace("\\", "/")))
    forms += [_windows(f) for f in forms]
    return tuple(dict.fromkeys(forms + [f.casefold() for f in forms]))


_kept_forms = functools.lru_cache(maxsize=1024)(_forms)


def fs_forms(raw):
    """What a path rule matches: fs_path(raw) and, when a `..` cut it short, also the lexically normalised path (the
    target unless a symlink redirects it); each also as Windows opens it (_windows) and casefolded, because the
    agent's file system may ignore case (macOS, Windows) whatever the signer's does. A call reads each path several
    times, and agents repeat paths: the forms of a short one are kept."""
    if not isinstance(raw, str):
        return []
    return list(_kept_forms(raw) if len(raw) <= 256 else _forms(raw))


def _windows(path):
    """`path` (with `/`) as Windows opens it: each part without an NTFS stream (`:…`, the drive's `C:` aside) and
    without trailing dots and spaces, so `C:/p/.env.`, `.env ` and `.env::$DATA` are `C:/p/.env`. A part that is all
    dots or spaces is kept."""
    parts = path.split("/")
    return "/".join(p if p in ("", ".", "..") else (
        p if i == 0 and re.fullmatch(r"[A-Za-z]:", p) else p.split(":")[0].rstrip(". ") or p)
        for i, p in enumerate(parts))


SPECIAL = ("http", "https", "ws", "wss", "ftp")   # the schemes a URL host is read for
_C0 = "".join(map(chr, range(0x21)))
_BAD = object()   # a host that looks like an address and is not a valid one


_TAB_OR_NL = str.maketrans("", "", "\t\n\r")
_VIEW_OR_BLOB = re.compile(r"(?i)(?:(?:view-source|blob):[\x00-\x20]*)*")
_URL_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):")
_TWO_SLASHES = re.compile(r"[/\\]{2}")
_HOST_END = re.compile(r"[/?#]")
_WITH_SCHEME = re.compile(r"(?i)[\x00-\x20]*((https?|wss?|ftp|file):|[a-z][a-z0-9+.-]*:(?![0-9])|[/\\]{2})")


def _whatwg_host(url):
    """(scheme, host) as a browser (WHATWG URL) reads `url`: leading and trailing controls and spaces and every tab
    and newline dropped, view-source: and blob: peeled, `\\` a `/`, any number of slashes after the scheme, the host
    after the last `@`. The host is None for a scheme that has none; the scheme is None for //host."""
    u = (url.translate(_TAB_OR_NL) if ("\t" in url or "\n" in url or "\r" in url) else url).strip(_C0)
    u = u[_VIEW_OR_BLOB.match(u).end():]
    m = _URL_SCHEME.match(u)
    scheme = m.group(1).lower() if m else None
    if scheme not in SPECIAL and (scheme or not _TWO_SLASHES.match(u)):
        return scheme, None
    rest = u[m.end():] if m else u
    host = _HOST_END.split(rest.replace("\\", "/").lstrip("/"), maxsplit=1)[0].rpartition("@")[2]
    return scheme, (host[:host.find("]") + 1] if host.startswith("[") and "]" in host else host.split(":")[0])


_HEX, _OCTAL, _DECIMAL = re.compile(r"0[xX][0-9A-Fa-f]*"), re.compile(r"0[0-7]+"), re.compile(r"[0-9]+")


def _number(part):
    """An IPv4 part in decimal, 0x hex or 0 octal, None for a name, -1 for a malformed number (08) or a decimal of more
    than 10 digits (over 2**32, and past Python's 4,300 digits int() refuses)."""
    if _HEX.fullmatch(part):
        return int(part[2:] or "0", 16)
    if _OCTAL.fullmatch(part):
        return int(part, 8)
    if _DECIMAL.fullmatch(part):
        return -1 if len(part) > 1 and part[0] == "0" or len(part) > 10 else int(part)
    return None


def _address(host):
    """The ipaddress object a host names (IPv4 in any of inet_aton's forms: 1 to 4 parts, decimal, hex or octal), None
    for a name, or _BAD for something that ends in a number but is no address."""
    if ":" in host:
        try:
            return ipaddress.IPv6Address(host.strip("[]").split("%")[0])
        except ValueError:
            return _BAD
    parts = host.split(".")
    if len(parts) > 1 and parts[-1] == "":
        parts.pop()
    if _number(parts[-1]) is None:
        return None
    if len(parts) > 4:
        return _BAD
    nums = [_number(p) for p in parts]
    if None in nums or -1 in nums or any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
        return _BAD
    return ipaddress.IPv4Address(nums[-1] + sum(n << 8 * (3 - i) for i, n in enumerate(nums[:-1])))


# Unicode's default-ignorable code points (DerivedCoreProperties): a URL parser (UTS #46, as browsers and Node read
# a host) drops the soft hyphen, zero-width spaces and joiners, variation selectors and tags, and refuses the rest
# (Hangul fillers, bidi controls), so dropping them all reads a host as the address it reaches, or holds more
_IGNORABLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e"
                        "\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8]"
                        "|[\U0001bca0-\U0001bca3]|[\U0001d173-\U0001d17a]|[\U000e0000-\U000e0fff]")


def _canonical_host(host):
    """Percent-decoded, without default-ignorable code points (_IGNORABLE), NFKC (fullwidth letters and digits),
    ideographic dots as dots, casefolded; an address in its canonical form, an IPv4-mapped or NAT64 IPv6 address as
    the IPv4 address it reaches."""
    h = unicodedata.normalize("NFKC", _IGNORABLE.sub("", unquote(host)))
    h = _IGNORABLE.sub("", h).replace("\u3002", ".").casefold()
    if not h.strip("."):   # nothing but invisible code points (and dots): no host to read, as an empty one is none
        return _BAD
    ip = _address(h)
    if ip is None or ip is _BAD:
        return ip or h
    ip = ip.ipv4_mapped or _nat64(ip) or ip if ip.version == 6 else ip
    return f"[{ip}]" if ip.version == 6 else str(ip)


def _nat64(ip):
    return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF) if int(ip) >> 32 == 0x64FF9B << 64 else None


def _special_address(host):
    ip = _address(host)
    if ip is None or ip is _BAD:
        return ip is _BAD
    ips = [ip]
    if ip.version == 6:   # IPv4-mapped, -compatible, 6to4 and NAT64 addresses reach the IPv4 address inside
        ips += [a for a in (ip.ipv4_mapped, ip.sixtofour, _nat64(ip)) if a]
        if int(ip) >> 32 == 0:
            ips.append(ipaddress.IPv4Address(int(ip)))
    return any(not a.is_global or a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
               or a.is_unspecified for a in ips)


def with_scheme(url):
    """`url`, with http:// in front when it has no scheme: a browser's address bar, and curl, read host[:port]/path as
    http."""
    clean = url.translate(_TAB_OR_NL) if ("\t" in url or "\n" in url or "\r" in url) else url
    if _WITH_SCHEME.match(clean):
        return url
    return "http://" + url


def url_info(url):
    """{scheme, host, internal} of a URL. `host` is canonical (_canonical_host). `internal`: the host is a loopback,
    private, link-local, shared, reserved or other non-global address (also inside IPv6), looks like an address but is
    none, or a browser and Python's urllib read different hosts from the URL (http://a\\@b/), which also sets
    `ambiguous`."""
    url = with_scheme(url)
    scheme, wh = _whatwg_host(url)
    try:
        rh = urlsplit(url).hostname
    except ValueError:   # urllib cannot read it (an unclosed [): the host is unknown
        return {"scheme": scheme, "internal": True}
    hosts = [_canonical_host(h) for h in (wh, rh) if h]
    if not hosts:
        return {"scheme": scheme}
    host = hosts[0]
    internal = _BAD in hosts or len(set(hosts)) > 1 or _special_address(host.strip("[]"))
    return {"scheme": scheme, "host": None if host is _BAD else host, "internal": internal,
            **({"ambiguous": True} if len(set(hosts)) > 1 else {})}


def public_read(cls, args):
    """Whether an http call only reads the public web (a run's public context: docs/policy-v2.md, provenance): GET or
    HEAD, no argument outside PUBLIC_READ_KEYS, and a URL, when it has one, of http or https to a public host, with no
    user or password in it as urllib or a browser reads it. A search with no URL is one: its query goes to the search
    tool's own provider."""
    if cls != "http" or not isinstance(args, dict) or not set(args) <= PUBLIC_READ_KEYS or \
            str(args.get("method") or "GET").upper() not in ("GET", "HEAD"):
        return False
    url = args.get("url")
    if url is None:
        return True
    if not isinstance(url, str):
        return False
    info = url_info(url)
    try:
        parts = urlsplit(with_scheme(url))
        userinfo = parts.username is not None or parts.password is not None
    except ValueError:
        return False
    # and as a browser reads it (12-07 review: `http:\\user:pw@host` and `http:/user@host` have no netloc for urllib)
    u = url.strip(_C0)
    m = _URL_SCHEME.match(u)
    authority = _HOST_END.split(u[m.end() if m else 0:].replace("\\", "/").lstrip("/"), maxsplit=1)[0]
    return info.get("scheme") in ("http", "https") and isinstance(info.get("host"), str) and not info.get("internal") \
        and not userinfo and "@" not in authority and not _INTERNAL_NAME.fullmatch(info["host"])


def url_target(url):
    """The URL reduced to scheme://canonical-host/, for rules that look for a host in any notation."""
    info = url_info(url)
    return f"{info.get('scheme') or ''}://{info['host']}/" if info.get("host") else None


# SQL as each dialect lexes it: (backslash escapes in '' and "", $tag$ quotes, nested /* */, # comments, [ident],
# `ident`, -- starts a comment only before a blank or a control character, a CR ends a -- or # comment as a LF does:
# PostgreSQL's scanner and SQL Server's documentation; MySQL and SQLite end one at a LF only). A statement that splits
# differently in two dialects (a comment or literal one hides and the other runs) is matched in every reading. A
# session or a server can change how literals read, so PostgreSQL with standard_conforming_strings off and MySQL with
# NO_BACKSLASH_ESCAPES are readings too, however the setting was made.
# lean: Oracle q'[...]' quotes and MySQL's ANSI_QUOTES are not modelled, and the PostgreSQL reading with backslash
# escapes takes them in "" too (more is held, never less); add a reading if a deployment uses them
SQL_DIALECTS = {"postgres": (False, True, True, False, False, False, False, True),
                "postgres-escapes": (True, True, True, False, False, False, False, True),
                "mysql": (True, False, False, True, False, True, True, False),
                "mysql-no-escapes": (False, False, False, True, False, True, True, False),
                "sqlite": (False, False, False, False, True, True, False, False),
                "mssql": (False, False, True, False, True, False, False, True)}
# a dollar-quote tag is an identifier: PostgreSQL's scanner takes any byte past ASCII as a letter (dolq_start)
_DOLLAR = re.compile(r"\$([A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*)?\$")
_MYSQL_RUN = re.compile(r"/\*M?!\d*")
_SQL_TEXT = re.compile(r"[^-#/'\"`\[$\x0b*]+")   # characters no dialect starts a comment, literal or quote with
_LINE_END = {False: re.compile("\n"), True: re.compile("[\r\n]")}


def sql_code(stmt, *dialect):
    """`stmt` with every comment a space, every literal or quoted identifier '' or "" and a vertical tab (whitespace to
    each dialect, not to a pattern's \\s) a space, as one dialect lexes it: what a keyword rule should see. None when a
    literal or comment is not closed (the database rejects it)."""
    code, closed = sql_read(stmt, *dialect)
    return code if closed else None


def sql_read(stmt, backslash, dollar, nest, hash_comment, brackets, backtick, dash_space, cr):
    """(what sql_code reads of `stmt`, whether every literal and comment closed): where one doesn't, the code read
    before it (a database may run the statements a `;` ends there, then fail). Each search starts where the last one
    ended, so a statement is read in time linear in its length."""
    out, i, n, runs = [], 0, len(stmt), 0   # runs: MySQL /*! ... */ open, whose */ closes it as a blank
    while i < n:
        c, two = stmt[i], stmt[i:i + 2]
        # MySQL's -- needs a blank or any control character after it (sql_lex.cc: my_isspace or my_iscntrl), DEL too
        if (two == "--" and (not dash_space or stmt[i + 2:i + 3] <= " " or stmt[i + 2:i + 3] == "\x7f")) or \
                (c == "#" and hash_comment):
            end = _LINE_END[cr].search(stmt, i)
            i = end.start() if end else n
            out.append(" ")
        elif hash_comment and stmt.startswith(("/*!", "/*M!"), i):   # MySQL runs what /*! ... */ holds, MariaDB /*M! too
            i, runs = _MYSQL_RUN.match(stmt, i).end(), runs + 1
            out.append(" ")
        elif two == "*/" and runs:
            i, runs = i + 2, runs - 1
            out.append(" ")
        elif two == "/*":
            depth, j, close = 1, i + 2, -1
            while depth:
                if close < j:   # the */ found last is still the next one until it is read
                    close = stmt.find("*/", j)
                    if close < 0:
                        return "".join(out), False
                # an opener that starts before the */ opens, even where they share the * (`/*/`): PostgreSQL's scanner
                # reads left to right, and its xcstart takes `/*` first
                opened = stmt.find("/*", j, close + 1) if nest else -1
                depth, j = (depth + 1, opened + 2) if opened >= 0 else (depth - 1, close + 2)
            out.append(" ")
            i = j
        elif c in "'\"" or (c == "`" and backtick) or (c == "[" and brackets):
            close = "]" if c == "[" else c
            escapes = (backslash and c in "'\"") or (c == "'" and stmt[i - 1:i] in ("E", "e")
                                                      and not re.match(r"\w", stmt[i - 2:i - 1]))
            j = i + 1
            while True:
                if j >= n:
                    return "".join(out), False
                if escapes and stmt[j] == "\\":
                    j += 2
                elif stmt[j] != close:
                    j += 1
                elif stmt[j + 1:j + 2] == close:
                    j += 2
                else:
                    break
            out.append("''" if c == "'" else '""')
            i = j + 1
        # a $ inside an identifier (`a$b`; `€$a$`: a byte past ASCII is an identifier's to PostgreSQL) opens no quote
        elif c == "$" and dollar and _DOLLAR.match(stmt, i) and not re.match(r"[\w$\x80-\U0010ffff]", stmt[i - 1:i]):
            tag = _DOLLAR.match(stmt, i).group(0)
            end = stmt.find(tag, i + len(tag))
            if end < 0:
                return "".join(out), False
            out.append("''")
            i = end + len(tag)
        elif m := _SQL_TEXT.match(stmt, i):   # a run of text, read in one step
            out.append(m.group())
            i = m.end()
        else:
            out.append(" " if c == "\x0b" else c)
            i += 1
    return "".join(out), True


A2A_PARTS = ("text", "file", "data")
A2A_NAME = re.compile(r"[!-~]+")   # printable ASCII without spaces: a name with one spelling for each logical name


def a2a_fields(args):
    """An agent-to-agent call's fields: what the A2A gateway sends (sender, the caller it authenticated; receiver, the
    upstream it names; skills, the ids of the skills the receiver's Agent Card lists; params, the JSON-RPC params) or
    run.transfer does (sender, receiver, modality, projector, size, digest, and with tracekit.integrations.c2c the
    fuser's weights hash), so a sender is the gateway's authenticated caller at tier T2 and the agent's own claim from
    run.transfer. `route` is sender->receiver, then ` via <projector>` when a transfer names one; `skills` the skill
    ids, sorted, matched as one JSON list like every list field, so a deny rule on it with `unless:
    '^\\[(("search"|"summarize"),?)*\\]$'` lets a message reach only a receiver offering no skill but those; `kinds` the
    message's part kinds, `hosts` the hosts its file parts point at, `size` the message's bytes (canonical JSON) or the
    transfer's; `weights` the hash the fuser's weights had, which a policy pins where an id (`projector`) is only the
    caller's word. The names (sender, receiver, projector, modality, weights, each skill and part kind) are matched in
    lower case, and the class's rules match in any case (Engine); a name that isn't printable ASCII without spaces (a
    look-alike or fullwidth letter, a zero-width or control character, a space around it) has spellings no rule
    written for its logical name matches, so `unreadable` names its field and the engine denies the call
    (TK-A2A-NAME). The signed arguments keep the caller's spelling."""
    params = args.get("params")
    message = params.get("message") if isinstance(params, dict) else None
    parts = [p for p in message["parts"] if isinstance(p, dict)] if isinstance(message, dict) and \
        isinstance(message.get("parts"), list) else []
    uris = [p["file"].get("uri") for p in parts if isinstance(p.get("file"), dict)]
    size = len(canonical(params)) if isinstance(params, dict) else args.get("size")
    names = {k: _name(args[k]) for k in ("sender", "receiver", "projector", "modality", "weights")
             if args.get(k) is not None}
    lists = {"skills": args.get("skills") or None,
             "kinds": [p.get("kind") or next((k for k in A2A_PARTS if k in p), "unknown") for p in parts] or None}
    names.update({k: [_name(x) for x in (v if isinstance(v, list) else [v])] for k, v in lists.items() if v})
    unreadable = [k for k, v in names.items() if v is None or isinstance(v, list) and None in v]
    names = {k: v for k, v in names.items() if k not in unreadable}
    sender, receiver, projector = names.get("sender"), names.get("receiver"), names.get("projector")
    return {**names, "skills": sorted(names["skills"]) if "skills" in names else None,
            "route": f"{sender}->{receiver}" + (f" via {projector}" if projector else "")
            if sender and receiver and "projector" not in unreadable else None,
            "hosts": sorted({url_info(u).get("host") or u for u in uris if isinstance(u, str)}) or None, "size": size,
            "unreadable": unreadable or None}


def _name(v):
    """`v` in lower case when it is a name (A2A_NAME), else None."""
    return v.lower() if isinstance(v, str) and A2A_NAME.fullmatch(v) else None


def extract(cls, tool, args, limit=None):
    """{field: value} for `cls`; a missing value is left out. SQL longer than `limit` characters (the engine's
    MAX_SUBJECT) isn't lexed: its `code` is the text as written, which every rule on it takes as TK-OVERSIZE."""
    if cls == "shell":
        out = {"command": first(args, *SHELL_KEYS)}
    elif cls == "fs":
        path = first(args, *PATH_KEYS)
        content = first(args, "content", "new_string", "new_source", "edits")
        out = {"path": fs_path(path) if isinstance(path, str) else path, "op": FS_OPS.get(tool) or args.get("op"),
               "content_digest": None if content is None else event_hash(content)}
        # Only newly written CI text: neither removed Edit text nor an unrelated large file is an ask subject. Under each
        # harness's name for it (OpenHands' and Copilot's file_text and new_str, OpenCode's newString, Cursor's
        # contents), every one sent, so a decoy under one name never hides the text under another
        written = "\n".join(args[k] for k in {"Write": ("content", "file_text", "contents"),
                                              "Edit": ("new_string", "new_str", "newString")}.get(tool, ())
                            if isinstance(args.get(k), str)) or None
        if isinstance(written, str) and any(_CI_WORKFLOW.search(p.casefold()) for p in fs_forms(path)):
            if all(m[1] for m in _CI_PUBLIC_SHA.finditer(written)):
                written = _CI_PUBLIC_SHA.sub("GITHUB_SHA", written)
            out["ci_workflow"] = written
        # the text of a call on an agent skill file, every string but its paths (the harnesses name it content,
        # new_string, file_text, new_str, ...). lean: an edit's old text is read too, so removing a !`cmd` line is held
        # as adding one is; read only the new text if that stops real work
        files = [path, *(args["paths"] if isinstance(args.get("paths"), list) else ())]
        if any(_AGENT_SKILL.search(p.casefold()) for f in files for p in fs_forms(f)):
            out["agent_skill"] = "\n".join(_texts({k: v for k, v in args.items() if k not in (*PATH_KEYS, "paths")}))
    elif cls in ("http", "browser"):
        url = first(args, "url")
        info = url_info(url) if isinstance(url, str) else {}
        out = {"url": url, "host": info.get("host"), "internal": info.get("internal")}
        # the query as a browser reads it: tabs and newlines dropped, up to the fragment
        query = re.sub(r"[\t\n\r]", "", url).partition("#")[0].partition("?")[2] if isinstance(url, str) else ""
        if cls == "browser":
            out.update(action=args.get("action"), scheme=info.get("scheme"))
            page, action = args.get("page_url"), tool.rpartition(":")[2]
            if action in TYPING and isinstance(page, str):
                out["sends_to"] = url_info(page).get("host")
            elif action in NAVIGATE and query:
                out["sends_to"] = info.get("host")
        else:
            out["method"] = str(args.get("method") or "GET").upper()
            # a GET carries data in its query, the URL's or a `params` argument's (requests' and LangChain's); one that
            # sends nothing but its URL's query names that URL as `link`: following a link as untrusted content gave
            # it adds no data (Engine, TK-P003). A call with a `urls` list gets no `link`: it reaches every URL there
            sends = out["method"] not in ("GET", "HEAD") or args.get("params") or any(
                args.get(k) is not None for k in BODY_KEYS)
            if sends or query:
                out["sends_to"] = info.get("host")
            if query and not sends and not args.get("urls"):
                out["link"] = url
    elif cls == "sql":
        stmt = first(args, "sql", "query", "statement")
        text = stmt if isinstance(stmt, str) else "\n;\n".join(stmt) if isinstance(stmt, list) and all(
            isinstance(s, str) for s in stmt) else None
        if text is None or limit is not None and len(text) > limit:
            code = [] if text is None else [text]
        else:
            # a reading whose literal or comment doesn't close is read up to its last `;`: a database that runs a
            # statement at a time (MySQL, SQLite) runs those, then fails. None closing is TK-SQL-PARSE (Engine)
            read = [sql_read(text, *d) for d in SQL_DIALECTS.values()]
            code = list(dict.fromkeys(c if closed else c[:c.rfind(";") + 1] for c, closed in read
                                      if closed or ";" in c)) if any(closed for _, closed in read) else []
        out = {"statement": stmt, "db": first(args, "db", "database"), "code": code or None,
               "verb": code[0].split()[0].upper() if code and code[0].split() else None}
    elif cls == "payment":
        out = {"amount": first(args, "amount", "amount_cents"), "currency": args.get("currency"),
               "payee": first(args, "payee", "to", "recipient"),
               "payees": [args[k] for k in PAYEE_KEYS if args.get(k) is not None] or None}
    elif cls == "email":
        to = args.get("to")
        to = [to] if isinstance(to, str) else to if isinstance(to, list) else []
        out = {"to": to, "attachments": args.get("attachments"),
               "recipients": [args[k] for k in RECIPIENT_KEYS if args.get(k) is not None] or None,
               "domains": sorted({a.rsplit("@", 1)[1].lower() for a in to if isinstance(a, str) and "@" in a})}
    elif cls == "mcp":
        server, name = None, tool
        if tool.startswith("mcp__"):   # Claude Code's mcp__server__tool
            server, _, name = tool[5:].partition("__")
        elif tool.startswith("mcp:"):
            server, _, name = tool[4:].partition("/")
        out = {"server": server, "tool": name, "args": args}
    elif cls == "a2a":
        out = a2a_fields(args)
    else:
        out = {}
    return {k: v for k, v in out.items() if v is not None}
