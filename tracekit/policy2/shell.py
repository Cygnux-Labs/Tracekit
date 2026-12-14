"""Structural shell parser for policy matching (design §4.4; no bashlex).

`parse(command)` returns every simple command the line would run, including those reached through wrappers, `sh -c`
strings, substitutions, heredocs into a shell, at or batch, trap's action and interpreter one-liners:
`{"argv": [...], "word": str, "via": [...], "pipeline": n, "glob": bool, "opaque": bool, "stdin": [...]}`. argv[0] is
a basename, the part after any `\\` casefolded and without a `.exe` (the agent's file system may ignore case: macOS
runs git for `Git`; Windows runs git.exe for git); `word` is that first word as written (a path, or the text of a name
an expansion builds); a first word with a `\\` is also read as Windows runs it, as a command of its own with that `\\`
as `/` (Git Bash runs 'C:\\x\\bash' as bash). `via` says how the command was reached (empty at top level); commands
with the same `pipeline` are stages of one pipeline, in order. `opaque`: what the command runs cannot be read from the
line (a glob, brace or expansion in its name, a shell or interpreter reading its script from a pipe, a file or
inherited stdin, `source` of a stream). `stdin`: the herestring and heredoc text the command reads (the names
`xargs rm <<< x` deletes). A command of the line itself also has `out` and `in`, the files its redirections write
and read, and `stage`, its place in its pipeline (0 first). `moved`: the stdin it inherits may be one the line moved (_reads_only). `background`: True when the
and-or list it is in ends in `&` (`a && b &` sends both), when it is in a block whose closing word that `&` follows
(`{ a; } &`, `while …; do a; done &`, if, for, select, case: from the and-or list the block opened in), or when one it
runs in does (a subshell, an `sh -c` string); absent otherwise.
Variables are not expanded and encodings are not decoded. A line it cannot parse raises ParseError.

`analyse(command)` also returns the normalised lines: each parsed script with quotes and escapes resolved and
redirections kept, and again with its program names casefolded when that differs, for rules that match a whole
command line; the words that name something besides the commands' argv: redirection targets, `VAR=` assignments
and the program an interpreter reads from a heredoc or herestring; the targets of the redirections that write a
file (`>`, `>>`, `>|`, `&>`, `&>>`, `<>`, `>&` to a name rather than a descriptor); and the code: the command and the
normalised lines without the text a command only writes into a file (the words of an echo or printf, the heredoc or
herestring a cat or tee copies, with its output redirected to a file a literal names; the text is cut only if every
later command in the same call is inert; a word with an expansion, or a body with a command substitution, is kept;
out of the command, only the top level's is cut).
"""
import ast
import base64
import collections
import contextvars
import functools
import itertools
import json
import math
import operator
import posixpath
import shlex
import urllib.parse

from .lazyre import re


class ParseError(ValueError):
    cause = "syntax"   # the TK-SHELL-PARSE cause it gives (compile.ENGINE_REASONS)


class _Unclosed(ParseError):
    cause = "quote"   # a ' " or $' the line doesn't close


class _Spent(ParseError):
    cause = "budget"   # the decision's work budget (MAX_WORK) is spent: what is left isn't read


class _Expansion(str):
    """A parameter expansion or command substitution as written, which bash may expand to nothing; `empty`: what it
    expands to when its variable is empty or unset (a default's word: ${X:-w} is w, with w's own expansions empty),
    else nothing; `word`: a default's word as written, read where a $HOME is kept (${X:-$HOME} may be $HOME);
    `quoted`: written inside double quotes, so bash neither splits nor globs what it expands to; `alt`: what it may
    expand to when each expansion with a word takes it (${X:+w} is w when X is set, ${X/*/w} w), its word's own
    expansions too, or None for `empty`. `values`: each text it may expand to (its word read so: _Parser.ways), or
    None for a plain one's (_Parser.ways: a variable's literals, else as written or empty); `unread`: more than
    MAX_READINGS."""
    empty = word = ""
    alt = values = None
    quoted = unread = False


class _Quoted(str):
    """Text of an expansion's word that quotes or a backslash make literal: never its pattern's end nor a &."""


class _Expanded(str):
    """A word holding variables this shell expands in it (`names`: not one the line gives a literal), whose values
    become code where bash parses the word again (_Parser.code). `whole`: each of its expansions is double-quoted, none
    is all of a list ("$@", "${a[@]}") and it has no pattern, so bash neither splits nor globs it: it stays one word,
    whatever its value (grammar.read)."""
    names = frozenset()
    whole = False


class _Whole(str):
    """Another reading's text of a `whole` word (_Expanded) that still holds one of its expansions: one word too."""
    whole = True


class _Spliced(_Expanded):
    """A word holding an expansion whose text the line makes and the parser can't read (_Parser.unsafe): code bash
    parses again from it (eval's words, sh -c's script, a trap's action, a script the line writes) may hold more than
    the parser reads there."""


class _At(str):
    """Text the line gives at `at` (its span there as written, quotes and all; in an argv, its words' indexes) and
    stands in verbatim at `inner` (None: quotes, escapes or joining make it differ): what lets a reader of the line join
    this parse to its own by position (analyse's `placed` and `programs`). `lit`: no expansion made its text (a
    variable's value the line gives elsewhere: `X=reboot; $X`). An expansion's word (_Expanded) has `at`, the source
    its text is made from, not where it is."""
    at = inner = None
    lit = False


def _placed(text, at, inner, lit=True):
    t = _At(text)
    t.at, t.inner, t.lit = at, inner, lit
    return t


def _place(text):
    """(at, inner) of code `text` in the line (_At's), or (None, None) where its text isn't the line's there: an
    expansion made it (a value a variable the line gives elsewhere holds), or the parser did."""
    return (text.at, text.inner) if getattr(text, "lit", False) else (None, None)


def _literal(raw):
    """Whether a word written `raw` holds no expansion outside '...' (\\$ and '$' are text)."""
    return not ("$" in raw or "`" in raw) or not re.search(r"[$`]", re.sub(r"\\.|'[^']*'", "", raw))


MAX_DEPTH = 32
# the texts a word may make as its expansions take each of their values (_Parser.ways), and the ways the words of a
# command that make more than its uniform readings combine (simple): past it the word or command is unread
# (TK-SHELL-PARSE's `readings`), so a word of 300 expansions costs no more than one of 8. 256 reads a docker or rsync
# line of seven defaults; each reading spends the parse budget (MAX_WORK), which bounds a hostile line's time
MAX_READINGS = 256
# what reading one more nested text costs beyond its characters (a parser of its own: _Parser.nested), so many short
# ones (an alias used a thousand times, each use read with each of its values) spend the budget as their time does
NESTED_COST = 64
# what each command read costs beyond its words: the engine reads each one several times over (its argv, effects,
# Tracekit's paths), so 32,000 one-letter commands (`a|a|…`, 63 KiB) spend the budget rather than a second of the signer.
# At most 15: a 64 KiB arithmetic line of 8,192 `$(id)` (test_arithmetic_expansion_parses_in_linear_time…) stays read
COMMAND_COST = 15
MAX_WORK = 1 << 18   # characters parsed in total, re-parsed consumer strings, the list each process call in
                     # interpreter code reads and the words each wrapper level copies included: 4 × the largest
                     # subject, so a worst-case command costs a fraction of a second of the signer (the parser holds
                     # the GIL)
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "rbash", "mksh", "ksh93", "yash", "posh", "lksh", "oksh"}
# shells whose language the parser doesn't read: the commands they get on their line or from stdin are opaque
FOREIGN_SHELLS = {"fish", "csh", "tcsh", "pwsh", "powershell", "nu", "xonsh", "elvish"}
# A top-level PowerShell wrapper is read by the same bounded translator as a PowerShell tool call.
_WRAPPER = re.compile(
    r"""\A\s*(?:"[^"\r\n]*[/\\](?:pwsh|powershell)(?:\.exe)?"|'[^'\r\n]*[/\\](?:pwsh|powershell)(?:\.exe)?'|"(?:pwsh|powershell)(?:\.exe)?"|'(?:pwsh|powershell)(?:\.exe)?'|(?:[^\s;|&]*[/\\])?(?:pwsh|powershell)(?:\.exe)?)(?:\s|$)""",
    re.I,
)
# shells whose grammar isn't bash's: code they read is held where it uses an operator only bash has (_Parser.nested)
_POSIX_SHELLS = SHELLS - {"bash", "rbash", "zsh"}
_BASH_ONLY = re.compile(r"&>|\|&|>&\s*(?![\d-])\S|\[\[|\$'|<<<")
# what may put bash in POSIX mode, where its grammar is POSIX's too
_POSIX_MODE = re.compile(r"\bposix\b|POSIXLY_CORRECT")
# shopt options that change how bash parses code (`#` as text, extglob's patterns, aliases, POSIX's grammar)
_PARSING_OPTIONS = {"interactive_comments", "extglob", "expand_aliases", "posix"}
# the options of uv run and uv tool run (uvx) that take a value, as uv 0.13 lists them, and their hidden aliases
# (--constraint, --trusted-host, ...): neither takes the other's, so the union reads both
UV_OPTS = ("--from", "-w", "--with", "--with-editable", "--with-requirements", "-c", "--constraints", "--constraint",
           "-b", "--build-constraints", "--build-constraint", "--overrides", "--override", "--env-file",
           "--python-platform", "--torch-backend", "--index", "--default-index", "-i", "--index-url",
           "--extra-index-url", "-f", "--find-links", "--index-strategy", "--keyring-provider", "-P",
           "--upgrade-package", "--upgrade-group", "--resolution", "--prerelease", "--prerelease-package",
           "--fork-strategy", "--exclude-newer", "--exclude-newer-package", "--no-sources-package",
           "--reinstall-package", "--link-mode", "-C", "--config-setting", "--config-settings",
           "--config-settings-package", "--no-build-isolation-package", "--no-build-package", "--no-binary-package",
           "--cache-dir", "--refresh-package", "-p", "--python", "--python-preference", "--python-fetch", "--color",
           "--allow-insecure-host", "--trusted-host", "--directory", "--project", "--config-file",
           "--preview-features", "--preview-feature", "--package", "--extra", "--no-extra", "--group", "--no-group",
           "--only-group", "--no-editable-package")
# npm 11's options that take a value and have a short form (@npmcli/config's definitions.js: -p is --parseable, a
# flag; --package has none), and npx's: its own -p (--package), -c (--call) and -n (--node-arg) besides (bin/npx-cli.js)
_NPM_OPTS = ("-c", "--call", "-C", "--prefix", "-L", "--location", "-m", "--message", "-w", "--workspace", "--package")
_NPX_OPTS = _NPM_OPTS + ("-p", "-n", "--node-arg")
# wrapper -> (options that take a value, positional arguments before the command); an option not named is read both
# ways (_unwrap)
WRAPPERS = {"command": ((), 0), "env": (("-u", "-C", "-P", "-a", "--unset", "--chdir", "--argv0"), 0), "nohup": ((), 0),
            "time": (("-f", "-o", "--format", "--output"), 0),
            "xargs": (("-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--max-lines",
                       "--max-args", "--max-procs", "--max-chars", "--process-slot-var"), 0),
            "busybox": ((), 0), "exec": (("-a",), 0), "timeout": (("-s", "-k", "--signal", "--kill-after"), 1),
            "nice": (("-n", "--adjustment"), 0),
            "sudo": (("-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-R", "-T", "--user", "--group", "--close-from",
                      "--chdir", "--host", "--prompt", "--role", "--type", "--other-user", "--chroot",
                      "--command-timeout"), 0),
            "doas": (("-u", "-C"), 0), "stdbuf": (("-i", "-o", "-e", "--input", "--output", "--error"), 0),
            "setsid": ((), 0), "chroot": (("--userspec", "--groups"), 1), "builtin": ((), 0),
            "nsenter": (("-t", "-S", "-G", "--target", "--setuid", "--setgid"), 0),
            "unshare": (("-R", "-w", "-S", "-G", "--root", "--wd", "--setuid", "--setgid", "--propagation",
                         "--setgroups", "--map-user", "--map-group", "--map-users", "--map-groups"), 0),
            "flock": (("-w", "-E", "--wait", "--timeout", "--conflict-exit-code"), 1),
            "ionice": (("-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid"), 0),
            # strace 6's options that take a value (an optional one, --x=v, is one word)
            "strace": (("-a", "-b", "-e", "-E", "-I", "-o", "-O", "-p", "-P", "-s", "-S", "-u", "-U", "-X", "--columns",
                        "--detach-on", "--env", "--interruptible", "--output", "--summary-syscall-overhead", "--attach",
                        "--trace-path", "--string-limit", "--summary-sort-by", "--summary-columns", "--user",
                        "--const-print-style", "--argv0", "--trace", "--trace-fds", "--abbrev", "--verbose", "--raw",
                        "--read", "--write", "--fault", "--inject", "--status", "--signal", "--kvm", "--syscall-limit",
                        "--stack-trace-frame-limit"), 0),
            "runuser": (("-u", "-g", "-G", "-s", "-w", "--user", "--group", "--supp-group", "--shell",
                         "--whitelist-environment"), 0),
            "taskset": ((), 1), "chrt": (("-T", "-P", "-D", "--sched-runtime", "--sched-period", "--sched-deadline"), 1),
            "unbuffer": ((), 0), "fakeroot": (("-l", "-s", "-i", "-b", "--lib", "--faked"), 0),
            "dbus-run-session": (("--config-file", "--dbus-daemon"), 0),
            "caffeinate": (("-t", "-w"), 0), "arch": (("-arch", "-d", "-e"), 0), "pkexec": (("--user",), 0),
            "gtimeout": (("-s", "-k", "--signal", "--kill-after"), 1), "npx": (_NPX_OPTS, 0),
            # pnpm dlx's and pnpm's own (pnpm 11: -p is --parseable, a flag)
            "pnpx": (("-C", "--dir", "-F", "--filter", "--package", "--allow-build"), 0), "corepack": ((), 0),
            # cmd.exe's switches start with / (// where MSYS rewrites one: cmd //c); wsl runs its words in its distro's
            # shell, or after -e, --exec or -- as the command itself (an option no table names is read both ways)
            "cmd": ((), 0), "wsl": (("-d", "--distribution", "--distribution-id", "-u", "--user", "--cd",
                                     "--shell-type"), 0),
            "bunx": (("-p", "--package"), 0), "dotenv": (("-e", "-v", "-p", "-f", "--file", "-q", "--quote", "--export"), 0),
            "catchsegv": ((), 0), "heaptrack": (("-o", "--output", "-p", "--pid"), 0),
            "faketime": (("-p", "--date-prog"), 1),
            "xvfb-run": (("-n", "--server-num", "-s", "--server-args", "-f", "--auth-file", "-e", "--error-file", "-w",
                          "--wait", "-p", "--xauth-protocol"), 0),
            "uvx": (UV_OPTS, 0),
            "torsocks": (("-u", "-p", "-a", "-P", "--user", "--pass", "--address", "--port"), 0),
            "proxychains": (("-f",), 0), "proxychains4": (("-f",), 0), "firejail": ((), 0),
            "sandbox-exec": (("-f", "-n", "-p", "-D"), 0), "ssh-agent": (("-a", "-E", "-t", "-O", "-P"), 0),
            "systemd-run": (("-u", "--unit", "-p", "--property", "-E", "--setenv", "--description", "--slice", "--uid",
                             "--gid", "--nice", "--working-directory", "-H", "--host", "-M", "--machine", "--on-active",
                             "--on-boot", "--on-startup", "--on-unit-active", "--on-unit-inactive", "--on-calendar"), 0),
            "valgrind": ((), 0), "ltrace": (("-a", "-A", "-D", "-e", "-F", "-l", "-n", "-o", "-p", "-s", "-u", "-w"), 0),
            "chpst": (("-u", "-U", "-b", "-e", "-/", "-n", "-l", "-L", "-m", "-d", "-o", "-p", "-f", "-c", "-r", "-t"), 0),
            "s6-setuidgid": ((), 1), "gosu": ((), 1), "su-exec": ((), 1), "with-contenv": ((), 0),
            "dumb-init": (("-r", "--rewrite"), 0), "tini": (("-p", "-e"), 0), "entr": ((), 0),
            "watchexec": (("-w", "--watch", "-W", "--watch-non-recursive", "-e", "--exts", "-f", "--filter", "-i",
                           "--ignore", "-d", "--debounce", "--delay-run", "-s", "--signal", "--stop-signal",
                           "--stop-timeout", "--shell", "-E", "--env", "--workdir", "--on-busy-update",
                           "--emit-events-to", "--project-origin", "--filter-file", "--ignore-file", "--poll",
                           "--color", "--log-file", "-j", "--filter-prog", "--fs-events"), 0),
            # npm's environment setters: cross-env's NAME=value words, env-cmd's file of them, envchain's keychain
            # namespace, before the command they run
            "cross-env": ((), 0), "env-cmd": (("-f", "--file", "-e", "--environments", "-r", "--rc-file"), 0),
            "envchain": ((), 1),
            # a multicall binary, as busybox
            "toybox": ((), 0),
            # screen's man page (macOS): -c -e -h -p -s -S -t take a value; -d/-D/-r/-R/-x take an optional session, so
            # they are read both ways; -X's command is read by Parser.screen_x. dtach's (-e, -r) and abduco's (-e) man
            # pages: the socket or session name is the one operand before the command (dtach's options follow it too:
            # _unwrap, _option_ends). daemonize's, cgexec's (libcgroup), proot's, numactl's, prlimit's and setpriv's man
            # pages, reflex's README, xcrun's man page (macOS)
            # lean: `screen -r NAME`, `dtach -a SOCKET`, `abduco -a NAME`, `xcrun -f TOOL` read the name as a command (a
            # name alone, as `NAME`); abduco's options after its session aren't read; read them if one turns up
            "screen": (("-c", "-e", "-h", "-p", "-s", "-S", "-t"), 0),
            "dtach": (("-e", "-r"), 1), "abduco": (("-e",), 1),
            "cgexec": (("-g",), 0),
            "daemonize": (("-c", "-e", "-E", "-o", "-p", "-l", "-u"), 0),
            "proot": (("-r", "-b", "-m", "-q", "-w", "-v", "-k", "-i", "-p", "-R", "-S"), 0),
            "numactl": (("-i", "-w", "-m", "-N", "-C", "-p", "-P", "--interleave", "--weighted-interleave",
                         "--membind", "--cpunodebind", "--physcpubind", "--preferred", "--preferred-many", "--offset",
                         "--shmmode", "--length", "--shmid", "--shm", "--file"), 0),
            "prlimit": (("-o", "--output", "-p", "--pid"), 0),
            "setpriv": (("--groups", "--inh-caps", "--ambient-caps", "--bounding-set", "--securebits", "--pdeathsig",
                         "--ptracer", "--selinux-label", "--apparmor-profile", "--landlock-access", "--landlock-rule",
                         "--seccomp-filter", "--rgid", "--egid", "--regid", "--ruid", "--euid", "--reuid"), 0),
            "xcrun": (("--sdk", "--toolchain"), 0),
            "reflex": (("-c", "-d", "-g", "-G", "-R", "-r", "-t", "--config", "--decoration", "--glob",
                        "--inverse-glob", "--inverse-regex", "--regex", "--shutdown-timeout", "--substitute"), 0),
            # compiler caches that run the compiler their words name (ccache's and sccache's man pages); flatpak-spawn
            # (its man page: --host runs the command outside the sandbox) and distrobox-host-exec run one on the host;
            # daemontools' setuidgid runs one as its account
            "ccache": ((), 0), "sccache": ((), 0),
            "flatpak-spawn": (("--forward-fd", "--env", "--unset-env", "--env-fd", "--directory", "--app-path",
                              "--usr-path", "--sandbox-expose", "--sandbox-expose-ro", "--sandbox-expose-path",
                              "--sandbox-expose-path-ro", "--sandbox-flag"), 0),
            "distrobox-host-exec": ((), 0), "setuidgid": ((), 1)}
WRAPPERS["gxargs"] = WRAPPERS["xargs"]   # GNU xargs as Homebrew installs it beside macOS's own
# wrapper or runner -> options known to take no value (_unwrap reads an option neither table names both ways), a
# short-option cluster of them too (`caffeinate -dims`, `sudo -Eu root`)
_UV_FLAGS = ("-q", "--quiet", "-v", "--verbose", "--frozen", "--locked", "--no-sync", "--isolated", "--no-project",
             "--offline", "--active", "--all-extras", "--no-dev", "--exact", "--refresh", "-U", "--upgrade", "-n",
             "--no-cache", "--native-tls", "--no-native-tls", "--preview", "--no-preview", "--no-progress",
             "--no-config", "--show-settings", "--managed-python", "--no-managed-python", "--no-python-downloads")
WRAPPER_FLAGS = {"caffeinate": ("-d", "-i", "-m", "-s", "-u"),
                 "xargs": ("-0", "-r", "-t", "-p", "-x", "-o", "--null", "--no-run-if-empty", "--verbose",
                           "--interactive", "--exit", "--open-tty"),
                 "env": ("-i", "-0", "-v", "--ignore-environment", "--null", "--debug"),
                 "timeout": ("-v", "--verbose", "--foreground", "--preserve-status"),
                 "gtimeout": ("-v", "--verbose", "--foreground", "--preserve-status"),
                 "time": ("-p", "-v", "-a", "-q", "--portability", "--verbose", "--append", "--quiet"),
                 "exec": ("-c", "-l"),
                 "sudo": ("-A", "-b", "-E", "-e", "-H", "-i", "-K", "-k", "-l", "-n", "-P", "-S", "-s", "-V", "-v",
                          "--askpass", "--background", "--preserve-env", "--edit", "--set-home", "--login",
                          "--remove-timestamp", "--reset-timestamp", "--list", "--non-interactive",
                          "--preserve-groups", "--stdin", "--shell", "--validate"),
                 "strace": ("-c", "-C", "-d", "-D", "-f", "-F", "-i", "-k", "-n", "-q", "-r", "-t", "-T", "-v", "-w",
                            "-x", "-y", "-z", "-Z", "--follow-forks", "--summary-only", "--summary", "--seccomp-bpf",
                            "--output-separately", "--no-abbrev"),
                 "flock": ("-s", "-x", "-u", "-n", "-o", "-F", "--shared", "--exclusive", "--unlock", "--nonblock",
                           "--close", "--no-fork", "--verbose"),
                 "setsid": ("-c", "-f", "-w", "--ctty", "--fork", "--wait"),
                 "npx": ("-y", "--yes", "-q", "--quiet"), "uvx": _UV_FLAGS, "uv": _UV_FLAGS,
                 "entr": ("-a", "-c", "-cc", "-d", "-n", "-p", "-r", "-s", "-z"),
                 "screen": ("-a", "-A", "-f", "-fn", "-fa", "-i", "-l", "-ln", "-L", "-m", "-O", "-q", "-U", "-v"),
                 "dtach": ("-a", "-A", "-c", "-n", "-N", "-p", "-E", "-z"),
                 "abduco": ("-a", "-A", "-c", "-n", "-f", "-l", "-p", "-q", "-r", "-v"),
                 "cgexec": ("--sticky",), "daemonize": ("-a", "-v"),
                 "proot": ("-0", "-n", "--root-id", "--netcoop"),
                 "numactl": ("-a", "--all", "-b", "--balancing", "-l", "--localalloc", "-s", "--show", "-H",
                             "--hardware", "--cpu-compress", "--huge", "--strict", "--touch", "--dump",
                             "--dump-nodes", "--version"),
                 # prlimit's resource options take their limits joined by = (--nofile=10): alone they are flags
                 "prlimit": ("-c", "-d", "-e", "-f", "-i", "-l", "-m", "-n", "-q", "-r", "-s", "-t", "-u", "-v", "-x",
                             "-y", "--core", "--data", "--nice", "--fsize", "--sigpending", "--memlock", "--rss",
                             "--nofile", "--msgqueue", "--rtprio", "--stack", "--cpu", "--nproc", "--as", "--locks",
                             "--rttime", "--noheadings", "--raw", "--verbose"),
                 "setpriv": ("--clear-groups", "-d", "--dump", "--keep-groups", "--init-groups", "--list-caps",
                             "--nnp", "--no-new-privs", "--reset-env"),
                 "xcrun": ("-v", "--verbose", "-n", "--no-cache", "-k", "--kill-cache", "-l", "--log", "-r", "--run",
                           "--show-sdk-path", "--show-sdk-version", "--show-sdk-build-version",
                           "--show-sdk-platform-path", "--show-sdk-platform-version"),
                 "reflex": ("--all", "--only-dirs", "--only-files", "--sequential", "-e", "--start-service", "-s",
                            "--verbose", "-v"),
                 "flatpak-spawn": ("--host", "--watch-bus", "--expose-pids", "--share-pids", "--latest-version",
                                   "--no-network", "--sandbox", "--clear-env", "-v", "--verbose"),
                 # yarn's before its subcommand, workspaces foreach's (berry: -p there is --parallel; after dlx, the
                 # option RUNNERS names, --package)
                 "yarn": ("-A", "--all", "-R", "--recursive", "-W", "--worktree", "-v", "--verbose", "-p", "--parallel",
                          "-i", "--interlaced", "-t", "--topological", "--topological-dev", "-n", "--dry-run",
                          "--no-private")}
WRAPPER_FLAGS["gxargs"] = WRAPPER_FLAGS["xargs"]
# the options bun must be given a value for, the next word when it isn't joined by `=` (one whose value is optional
# takes it only joined by `=`: --config, --inspect); before its x as well, so the value of one isn't its subcommand
_BUN_VALUED = {"--cwd", "-r", "--preload", "--require", "--import", "--conditions", "--main-fields", "--extension-order",
               "--tsconfig-override", "-d", "--define", "--drop", "-l", "--loader", "--jsx-factory", "--jsx-fragment",
               "--jsx-import-source", "--jsx-runtime", "--env-file", "--port", "--title", "--console-depth",
               "--elide-lines", "-F", "--filter", "--shell", "--install", "--unhandled-rejections", "--watch-kill-signal",
               "--fetch-preconnect", "--max-http-header-size", "--dns-result-order", "--user-agent"}
WRAPPER_FLAGS["faketime"] = ("-m", "-f", "--exclude-monotonic", "--disable-shm")
WRAPPER_FLAGS["xvfb-run"] = ("-a", "--auto-servernum", "-l", "--listen-tcp")
# runner -> (its subcommands that run a command, options that take a value, positional arguments before the command;
# "--": the command follows a `--`, after the tools to run it with)
# lean: a wrapper or runner not named here hides what it runs from the rules anchored on a command's name (TK-D001,
# TK-D003, TK-D010, ...); name it here when one turns up (docs/limits.md)
RUNNERS = {"uv": (("run",), UV_OPTS, 0), "hatch": (("run",), (), 0),
           "conda": (("run",), ("-n", "--name", "-p", "--prefix", "--cwd"), 0),
           "poetry": (("run",), ("-C", "--directory", "-P", "--project"), 0), "pipenv": (("run",), (), 0),
           "pdm": (("run",), ("-p", "--project"), 0), "direnv": (("exec",), (), 1),
           "launchctl": (("asuser",), (), 1),   # macOS: launchctl asuser UID command
           "pipx": (("run",), ("--spec", "--python", "--python-args", "--with", "--fetch-python", "-i", "--index-url",
                              "--pip-args", "--cooldown", "--backend"), 0),
           "op": (("run",), ("--env-file", "--account", "--config", "--environment"), 0),
           "doppler": (("run",), ("-p", "--project", "-c", "--config", "--token", "--scope", "--mount"), 0),
           "mise": (("exec", "x"), ("-C", "--cd", "-j", "--jobs"), "--"),
           "npm": (("exec", "x"), _NPM_OPTS, 0),
           "pnpm": (("exec", "dlx"), ("-C", "--dir", "-F", "--filter", "--package"), 0),
           "yarn": (("exec", "dlx"), ("-p", "--package", "-j", "--jobs", "--from", "--include", "--exclude"), 0),
           "bun": (("x", "run"), ("-p", "--package", *_BUN_VALUED), 0),
           "bundle": (("exec",), ("--gemfile",), 0), "rye": (("run",), ("--pyproject",), 0),
           "pixi": (("run", "exec"), ("-e", "--environment", "--manifest-path", "-s", "--spec", "-c", "--channel"), 0),
           "micromamba": (("run",), ("-n", "--name", "-p", "--prefix", "-r", "--root-prefix", "--cwd", "-a",
                                     "--attach", "--label"), 0),
           "mamba": (("run",), ("-n", "--name", "-p", "--prefix", "--cwd"), 0), "rustup": (("run",), (), 1),
           # Tracekit's srt-proxy decider starts the program its words name, after its options or a `--`
           "tracekit": (("srt-decider",), ("--allow-domain", "--agent"), 0),
           # Procfile runners, secret injectors, version managers, profilers: each runs the command its words name
           "honcho": (("run",), ("-e", "--env", "-d", "--app-root", "-f", "--procfile"), 0),
           "foreman": (("run",), ("-e", "--env", "-d", "--root", "-f", "--procfile"), 0),
           "chamber": (("exec",), ("-b", "--backend", "-r", "--retries", "--kms-key-alias", "--min-throttle-delay"),
                       "--"),
           "aws-vault": (("exec",), ("-d", "--duration", "-t", "--mfa-token", "-r", "--region", "--prompt",
                                     "--backend", "--keychain", "--config"), 1),
           "infisical": (("run",), ("--env", "--path", "--projectId", "--token", "--domain", "--tags"), "--"),
           "asdf": (("exec",), (), 0), "pyenv": (("exec",), (), 0), "rbenv": (("exec",), (), 0),
           "nodenv": (("exec",), (), 0), "volta": (("run",), ("--node", "--npm", "--pnpm", "--yarn", "--env"), 0),
           "fnm": (("exec",), ("--using",), 0), "devbox": (("run",), ("-c", "--config", "-e", "--env", "--env-file"), 0),
           "perf": (("stat", "record", "trace"), ("-e", "--event", "-o", "--output", "-p", "--pid", "-t", "--tid", "-C",
                                                  "--cpu", "-c", "--count", "-F", "--freq", "-r", "--repeat", "-I",
                                                  "--interval-print", "-G", "--cgroup", "-u", "--uid", "-m",
                                                  "--mmap-pages", "-x", "--field-separator", "--call-graph"), 0),
           "rr": (("record",), ("-o", "--output-trace-dir"), 0),
           "dotenvx": (("run",), ("-f", "--env-file", "-fv", "--env-vault-file", "-fk", "--env-keys-file", "-e", "--env",
                                  "--convention", "-l", "--log-level"), 0),
           "teller": (("run",), ("-c", "--config"), 0), "tox": (("exec",), ("-e", "-c", "--conf", "--root",
                                                                           "--workdir", "-x", "--override"), "--"),
           # nvm's exec runs its command with the node version its first word names
           # lean: `nvm exec CMD`, the version left to .nvmrc, is read as a version and its arguments; read both when
           # an agent uses it
           "nvm": (("exec",), (), 1)}
# a runner whose subcommand that runs a command is more than one word: the words before the one named in RUNNERS
# (`hatch env run a-command` runs it as `hatch run` does, in a named environment; `hatch env show` runs nothing)
RUNNER_LEADS = {"hatch": ("env",)}
# bwrap's options that take two words; a flag of its takes none, any other one word (read both ways: _bwrap)
_BWRAP_TWO = frozenset(("--bind", "--bind-try", "--dev-bind", "--dev-bind-try", "--ro-bind", "--ro-bind-try", "--symlink",
                        "--setenv", "--file", "--bind-data", "--ro-bind-data", "--chmod", "--bind-fd", "--ro-bind-fd"))
_BWRAP_FLAGS = frozenset(("--unshare-all", "--share-net", "--unshare-user", "--unshare-user-try", "--unshare-ipc",
                          "--unshare-pid", "--unshare-net", "--unshare-uts", "--unshare-cgroup", "--unshare-cgroup-try",
                          "--die-with-parent", "--as-pid-1", "--new-session", "--clearenv", "--disable-userns",
                          "--assert-userns-disabled", "--level-prefix"))
# gdb's options that take a value (the program is its first word that is neither one nor its value)
_GDB_VALUED = frozenset(("-ex", "--eval-command", "-iex", "--init-eval-command", "-x", "--command", "-ix",
                         "--init-command", "-p", "--pid", "-c", "--core", "-d", "--directory", "-s", "--symbols", "-e",
                         "--exec", "-se", "-cd", "-b", "-l", "-tty", "-D", "--data-directory", "-i", "--interpreter"))
_LLDB_VALUED = frozenset(("-o", "--one-line", "-O", "--one-line-before-file", "-s", "--source", "-S",
                          "--source-before-file", "-k", "--one-line-on-crash", "-K", "--source-on-crash", "-f", "--file",
                          "-c", "--core", "-a", "--arch", "-p", "--attach-pid", "-n", "--attach-name"))
# GNU parallel runs its command words through a shell, as watch does; these options take a value
PARALLEL_OPTS = {"-a", "-d", "-E", "-I", "-j", "-n", "-N", "-L", "-P", "-S", "-s", "-C", "--arg-file", "--delimiter", "--jobs",
                 "--max-procs", "--max-args", "--max-lines", "--max-chars", "--sshlogin", "--sshloginfile", "--slf",
                 "--colsep", "--joblog", "--results", "--tmpdir", "--workdir", "--wd", "--timeout", "--retries", "--delay",
                 "--env", "--tag-string", "--transfer-file", "--return", "--basefile", "--bf"}
# commands that run a string through a shell: -c anywhere in their arguments (getopt permutes)
DASH_C = {"su", "script"}
_STREAM = re.compile(r"/dev/(?:stdin|fd/)|/proc/[^/]+/(?:task/[^/]+/)?fd/")


def _stream(path):
    """Whether a path names a stream, not a file: stdin, a descriptor or a process substitution, however it is spelled
    (`//dev/stdin`, `/dev/./stdin`, `/proc/thread-self/fd/0`, `/proc/$$/task/1/fd/0`, `/dev/fd/$fd`)."""
    if path.startswith("<("):
        return True
    return path.startswith("/") and bool(_STREAM.match("/" + posixpath.normpath(path).lstrip("/")))


KEYWORDS = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "{", "}", "!"}
# bash's reserved words: an alias of one is expanded where the word is one (`alias do='do cmd;'`)
_RESERVED = KEYWORDS | {"for", "select", "case", "esac", "in", "function", "coproc", "time", "[[", "]]"}
_KEYWORDS_ALL = KEYWORDS | frozenset(("for", "select", "case"))
_KEYWORDS_AND_FUNC = _KEYWORDS_ALL | frozenset(("function", "coproc"))
_ECHO_FLAGS = re.compile(r"-[neE]+")
_IFS_VAR = re.compile(r"\$\{IFS\}|\$IFS(?!\w)")
_REDIR_RAW = re.compile(r"\d+|\{\w+\}")
_SUBSCRIPT_OPEN = re.compile(r"[A-Za-z_]\w*\[(?![^]]*\])")
_ASSIGN_NAME = re.compile(r"\w+")
_WS_RE = re.compile(r"[ \t\n]")
_GLOB_CHAR_RE = re.compile(r"[*?[]")
_SUB_BRACE_RE = re.compile(r"\$\(|`|[<>]\(")
_HEADER_QUOTED_BAD = re.compile(r"[$`\s'\"\\]")
SSH_OPTS = set("-b -c -D -E -e -F -I -i -J -L -l -m -O -o -p -Q -R -S -W -w".split())
KINDS = [("python", re.compile(r"(?:pyw?|pypy|pythonw?)[0-9.]*t?")), ("node", re.compile(r"node|nodejs")),
         ("bun", re.compile(r"bun")), ("deno", re.compile(r"deno")), ("perl", re.compile(r"perl[0-9.]*")),
         ("ruby", re.compile(r"ruby[0-9.]*")), ("php", re.compile(r"php[0-9.]*")), ("lua", re.compile(r"lua[0-9.]*|luajit")),
         ("awk", re.compile(r"[gmn]?awk")), ("sed", re.compile(r"g?sed"))]
# each interpreter's options whose value is its code (php's -B, -R and -E run code before, for and after each line of
# stdin), the first its usual one, and their long forms
CODE_FLAGS = {"python": "c", "node": "ep", "bun": "ep", "deno": "", "perl": "eE", "ruby": "e", "php": "rBRE", "lua": "e"}
_JS_KIND = {"bun": "node", "deno": "node"}   # bun's and deno's code is JavaScript: read it as node's
LONG_CODE = {"node": ("--eval", "--print"), "bun": ("--eval", "--print"), "php": ("--run", "--process-begin", "--process-code", "--process-end")}
# options of an interpreter that take a value (so the word after them is not the script)
INTERP_VALUE_OPTS = {"-W", "-X", "-r", "-I", "--require", "--input-type", "-d", "-c", "--import", "--loader",
                     "--experimental-loader"}
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=")
_COMMAND_NAME_ASSIGN = re.compile(r"(?:PATH|BASH_ENV|ENV)(?:\[[^]]*\])?\+?=")
# variables whose value bash runs: a prompt (PS0, PS1 and PS2 in an interactive shell, PS4 under xtrace, any with
# ${X@P}) is expanded as double-quoted text is, after its \ escapes; PROMPT_COMMAND is a script an interactive shell
# runs; BASH_ENV and ENV are expanded so and the file they name is sourced by a new shell (ENV by an interactive one
# only: _interactive); BASH_CMDS and BASH_ALIASES give a command name a path or an alias (_Parser.code_variable); git
# runs its editor, pager, ssh, askpass, external diff and proxy as a command, from these or its EDITOR's fallbacks
_CODE_VARIABLES = {"PS0": "prompt", "PS1": "prompt", "PS2": "prompt", "PS4": "prompt", "PROMPT_COMMAND": "script",
                   "BASH_ENV": "file", "ENV": "file", "BASH_CMDS": None, "BASH_ALIASES": None,
                   **dict.fromkeys(("GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_SSH_COMMAND", "GIT_SSH",
                                    "GIT_ASKPASS", "SSH_ASKPASS", "GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND", "EDITOR",
                                    "VISUAL", "PAGER"), "script")}
# builtins that take variable names, where bash evaluates a NAME[subscript] (test, [ and [[ after -v, printf's -v)
_NAME_BUILTINS = {"read", "unset", "declare", "typeset", "local", "readonly", "export", "mapfile", "readarray",
                  "getopts", "wait", "test", "[", "[[", "printf"}
_VARIABLE_SETTING_BUILTINS = {"read", "mapfile", "readarray", "declare", "typeset", "local", "export", "readonly",
                             "let", "eval", "unset"}
# bash's builtins (enable -a)
_BASH_BUILTINS = frozenset((
    ".", ":", "[", "alias", "bg", "bind", "break", "builtin", "caller", "cd", "command", "compgen", "complete", "compopt",
    "continue", "declare", "dirs", "disown", "echo", "enable", "eval", "exec", "exit", "export", "false", "fc", "fg",
    "getopts", "hash", "help", "history", "jobs", "kill", "let", "local", "logout", "mapfile", "popd", "printf", "pushd",
    "pwd", "read", "readarray", "readonly", "return", "set", "shift", "shopt", "source", "suspend", "test", "times",
    "trap", "true", "type", "typeset", "ulimit", "umask", "unalias", "unset", "wait"))
# what may set any variable of the shell, now or later (a DEBUG trap, an alias with expand_aliases on, a sourced file)
_SETS_ANY = _VARIABLE_SETTING_BUILTINS | {"source", ".", "trap", "getopts", "wait", "alias", "shopt", "enable",
                                          "compgen"}   # compgen -V NAME (bash 5.3)


def _sets_with_v(argv):
    """printf -v NAME, also attached (-vNAME, -v'NAME'): it sets NAME."""
    return argv[0] == "printf" and any(a.startswith("-v") for a in argv[1:])


def _sets_keyword(argv):
    """set -k (or -o keyword) may be on: every later NAME=value word is then an assignment, and one before a special
    builtin stays in POSIX mode. Any option cluster with a k, a `keyword` word, or a word the parser can't read counts;
    words after `--` are positional parameters."""
    if argv[0] != "set":
        return False
    words = argv[1:argv.index("--")] if "--" in argv else argv[1:]
    return any(re.search(r"[$`*?[]", w) or re.fullmatch(r"-[A-Za-z]*k[A-Za-z]*", w) or w == "keyword" for w in words)


def _names_ifs(command):
    """Whether a line may name IFS in any spelling: with its quotes, backslashes and $'…' escapes resolved
    (`I"F"S`, `I\\FS`, `$'\\x49'FS`), or an indirect expansion (${!x}), which may name any variable."""
    plain = _ANSI_C_STRING.sub(lambda m: _ansi_c(m.group(1)), command)
    return "IFS" in _QUOTING.sub("", plain) or "${!" in command


_ANSI_C_STRING = re.compile(r"\$'((?:\\.|[^'\\])*)'")
_QUOTING = re.compile(r"[\"'\\\n]")


# a variable's value read through as a program's path (_Parser.simple): only the characters of an ordinary path, so a
# value a changed IFS would split there (`X=/usr/bin/sudo,id`) is not
_PLAIN_PATH = re.compile(r"[A-Za-z0-9_./~+-]+")


_SETS_NAME = re.compile(r"\b[A-Za-z_]\w*(?:\[[^]]*\])?\+?=|\$\{[A-Za-z_]\w*:?=|\b(?:for|select)\s+[A-Za-z_]\w*\b|"
                        r"\(\([^)]*")
_SETS_ANY_TEXT = re.compile(r"\b(?:" + "|".join(sorted(_SETS_ANY - {"wait"})).replace(".|", "") + r")\b|\bprintf\s+-v|"
                            r"\bwait\b[^;&|\n]*?\s-[A-Za-z]*p|(?:^|[\s;&|(])\.\s")   # (wait sets one only with -p)


def _settings(text):
    """Where shell text may give a variable a value, read in one pass: ({each name an assignment (`name=`, `name+=`,
    `${name:=…}`, a subscript's too), a loop or arithmetic names: its last place}, the last place of any builtin that
    sets variables by name (read, eval, declare …, printf -v, source), the last place of set or shift (a function's
    positional parameters)). _Parser.stable asks it once per name, not a search of the text per name and loop."""
    last = {}
    for m in _SETS_NAME.finditer(text):
        for n in re.findall(r"[A-Za-z_]\w*", m.group()):
            last[n] = m.start()
    return last, max((m.start() for m in _SETS_ANY_TEXT.finditer(text)), default=-1), \
        max((m.start() for m in re.finditer(r"\b(?:set|shift)\b", text)), default=-1)


# commands that print only what files or the system hold, and those that print their own words (a name, a path, a
# date, numbers), which are plain when those words are (_reads_only)
_READERS = {"cat", "head", "tail", "grep", "egrep", "fgrep", "rg", "cut", "sort", "uniq", "wc", "nproc", "tr", "ls"}
_ECHOERS = {"date", "basename", "dirname", "mktemp", "realpath", "readlink", "seq", "pwd", "whoami", "id", "uname"}
_PLAIN_WORD = re.compile(r"[\w./:,@%+=~${}-]*")   # (a $NAME in one is a value the line doesn't make: unsafe's)
_ECHO_OPTIONS = re.compile(r"-[neE]+")


def _digits_only(c):
    """Whether a command prints only digits (and blanks) whatever it reads: grep -o of a digit class, tr -dc of the
    digits, wc counting its stdin."""
    argv = c["argv"]
    if argv[0] in ("grep", "egrep") and any(re.fullmatch(r"-[a-zA-Z]*o[a-zA-Z]*", a) for a in argv[1:]):
        pattern = [a for a in argv[1:] if not a.startswith("-")][:1]
        return bool(pattern) and bool(re.fullmatch(r"(?:\[0-9\]|\\d|\[\[:digit:\]\])[+*]?", pattern[0]))
    if argv[0] == "tr":
        return argv[1:2] == ["-dc"] and argv[2:] in (["0-9"], ["[:digit:]"])
    return argv[0] == "wc" and all(a.startswith("-") for a in argv[1:]) and not c.get("in")


_LINE_SUBSTITUTION = re.compile(r"\$\((?!\()|`")   # a command substitution on a line (_Parser.line_substitutes)
# a substitution bash runs as a file's bytes, with no program: $(<f), $(0<f), `<f` (_Parser.unsafe)
_FILE_SUBSTITUTION = re.compile(r"(?:\$\(|`)\s*\d*<(?![<(&])")
# a parameter that is a number whatever the line does: $?, $#, $$, $!, $-'s flags, a length ${#X}
_NUMBER = re.compile(r"\$(?:[?#$!-]|\{#\w*\})")
# an expansion with no operator: $X, ${X}, $1, ${10}, $@, ${@} (_Parser.unsafe's code reading)
_PLAIN_EXPANSION = re.compile(r"\$(?:[A-Za-z_]\w*|[0-9@]|\{(?:[A-Za-z_]\w*|[0-9]+|@)\})")


def _prints(cmds, ctx):
    """What commands (a word's substitutions) print: 0 only digits (one pipeline whose last stage prints only digits,
    _digits_only), 1 what files and the system hold (_reads_only), 2 text the line may make (_Parser.unsafe)."""
    if cmds and _digits_only(cmds[-1]) and len({c["pipeline"] for c in cmds}) == 1:
        return 0
    return 1 if _reads_only(cmds, ctx) else 2


def _arith_names(text):
    """The variables arithmetic text evaluates the values of: its names, and "@" for a positional parameter in it."""
    return set(re.findall(r"[A-Za-z_]\w*", text)) | ({"@"} if re.search(r"\$\{?[0-9@*]", text) else set())


def _sets_positional(args):
    """Whether `set args` replaces $1 and the rest: an operand, `--` or `-`; not options alone (`set -e`, `set -o
    pipefail`: an o takes the next word)."""
    i = 0
    while i < len(args):
        if args[i] in ("--", "-") or not args[i].startswith(("-", "+")):
            return True
        i += 2 if "o" in args[i][1:] else 1
    return False


def _reads_only(cmds, ctx):
    """Whether commands (a substitution's, a pipeline's) only print what files or the system hold, not text the line
    makes: each one of _READERS, of _ECHOERS with plain words, or echo of variables the line gives no such text
    (`echo "$r"`), given no text of the line to print (a herestring or heredoc) and reading no file the line writes
    text it makes into (made_files: its own text, a crafting program's, or a copy of one; a pattern may name one);
    tr only deleting or squeezing; or any, when they are one pipeline whose last stage prints only digits
    (_digits_only: `a; wc -l` prints a's text too). What a file the line doesn't write holds is trusted as running it
    is (read_file reads only what the line writes); a value read, mapped or given as a parameter isn't such a file's,
    nor is a descriptor a reader is given (`<&3`) or a stdin it inherits where the line may have moved that (`exec <
    f1` before it, `{ …; } <<< x`, `x | eval "$(cat)"`, code bash reads again: the command's `moved`). A stdin the
    call itself gives (`n=$(grep -c x $f)` with $f empty) is trusted as a file on disk is."""
    made = ctx["made_files"]
    if cmds and _digits_only(cmds[-1]) and len({c["pipeline"] for c in cmds}) == 1:
        return True
    for c in cmds:
        argv, given = c["argv"], c["argv"][1:] + list(c.get("in", ()))
        operands = [a for a in argv[1:] if not a.startswith("-")]
        if argv[0] not in _READERS and not (argv[0] in _ECHOERS and all(map(_PLAIN_WORD.fullmatch, argv[1:]))) and \
                not (argv[0] == "echo" and all(
                    _ECHO_OPTIONS.fullmatch(a) or (v := _PLAIN_VARIABLE.fullmatch(a)) and not v.group(1).isdigit()
                    and v.group(1) not in ctx["unread_values"] | ctx["opaque_values"] for a in argv[1:])) or \
                c["stdin"] or "*" in made or c["glob"] and made or \
                any(base_name(w) in made for w in given) or \
                any(re.fullmatch(r"\d+|-", f) or _stream(f) or made and re.search(r"[$`]", f) for f in given) or \
                argv[0] in _READERS and argv[0] not in ("nproc", "ls") and not c.get("stage") and not c.get("in") and \
                len(operands) <= (argv[0] in ("grep", "egrep", "fgrep", "rg")) and \
                (c.get("moved", True) or ctx["stdin_moved"]) or \
                argv[0] == "tr" and not re.fullmatch(r"-[ds]+", argv[1] if argv[1:] else ""):
            return False
    return True


# NAME OP after a ${: a parameter (a special one, an array element, an indirect name too) with a default or an
# assignment (-, =), an alternate (+), each with or without the colon, a prefix or suffix removal (#, ##, %, %%) or
# a pattern substitution (/, //, /#, /%): its word follows. Matched on the pieces dquote reads, one character each
# (\x01 for an expansion or quoted text)
_OPERATOR = re.compile(r"!?(?:[A-Za-z_]\w*|\d+|[@*#?$!-])(?:\[[^]]*\])?(:?[-=+]|##?|%%?|/[/#%]?)")


def _assignments(ways):
    """Each way the expansions of `ways` (_Parser.ways) take a value at once; None past MAX_READINGS, an unread word or
    command (never fewer ways: any of them may be the one that runs). The command substitutions, read as written or
    empty, take one of those together: a mix of them makes no text a rule reads that all as written or all empty
    doesn't (`echo "a: $(grep -c a f) b: $(grep -c b f)"` is 2 readings, not 2 to the power of its substitutions)."""
    subs = [p for p, w in ways.items() if _SUBSTITUTION.match(p) and not p.startswith("$((") and w == (str(p), "")]
    rest = {p: w for p, w in ways.items() if p not in subs}
    if math.prod(map(len, rest.values())) * (2 if subs else 1) > MAX_READINGS:
        return None
    return [{**dict(zip(rest, c)), **{p: str(p) if written else "" for p in subs}}
            for written in ((True, False) if subs else (True,)) for c in itertools.product(*rest.values())]


# a bracket expression of a pathname pattern: whether it is negated, and its set (a ] first is one of its characters)
_BRACKET = re.compile(r"\[([!^]?)(\]?[^]]*)\]")
# $NAME or ${NAME}, fully matched, and a function's positional parameter $1 to $9 (_Parser.call)
_PLAIN_VARIABLE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*|[0-9])\}?")


class _Every:
    def __contains__(self, name):
        return True


_EVERY = _Every()   # _Parser.set_names once a command that may set any variable ran
# what bash splits or globs in an unquoted expansion's value (IFS as bash sets it)
_SPLIT_OR_GLOB = re.compile(r"[ \t\n*?[]")
# variables bash itself sets as the line runs, whatever the line gives them: never known (track_values). $_ is the
# last word of the command before; REPLY, OPTARG, MAPFILE, BASH_REMATCH what read, getopts, mapfile and [[ =~ ]] set;
# the rest bash keeps up to date (OLDPWD at a cd, COPROC at coproc, the BASH_ and COMP_ families)
_BASH_SETS = {"_", "REPLY", "OPTARG", "OPTIND", "OPTERR", "MAPFILE", "FUNCNAME", "PIPESTATUS", "COPROC", "OLDPWD",
              "DIRSTACK", "GROUPS", "LINENO", "RANDOM", "SRANDOM", "SECONDS", "EPOCHSECONDS", "EPOCHREALTIME", "HISTCMD",
              "PPID", "UID", "EUID", "SHLVL", "LINES", "COLUMNS", "HOSTNAME", "HOSTTYPE", "MACHTYPE", "OSTYPE",
              "READLINE_LINE", "READLINE_POINT", "READLINE_MARK", "READLINE_ARGUMENT"}


def _bash_sets(name):
    return name in _BASH_SETS or name.startswith(("BASH", "COMP_"))
# a line that may download (TK-D002's curl or wget, in any case): a function there isn't read (_Parser.define)
_DOWNLOADS = re.compile(r"(?i)curl|wget")
# a function definition where a command starts: `name()` or `function name [()]` (its body follows, _Parser.define)
_FUNCTION = re.compile(r"function[ \t]+([A-Za-z_][\w.:-]*)[ \t]*(?:\([ \t]*\))?|([A-Za-z_][\w.:-]*)[ \t]*\([ \t]*\)")
# names a function can't take here: bash's reserved words, and the builtins whose meaning this parser relies on to know
# a variable's value or the working directory (export, unset, cd), or that bash calls by itself
_UNREAD_FUNCTIONS = KEYWORDS | {"for", "in", "case", "esac", "select", "function", "time", "coproc", "[[", "]]", "cd",
                                "pushd", "popd", "export", "unset", "command_not_found_handle"}
_ESAC = re.compile(r"esac(?=[\s;&|)]|$)")
# "$@" and its kin: a function's arguments, each a word (_Parser.call); $* and "$*" too
_ALL_ARGUMENTS = ('"$@"', '"${@}"', "$@", "${@}", "$*", "${*}", '"$*"', '"${*}"')
_PLAIN = re.compile(r"""[^ \t\n;&|()<>\\'"$`]+""")   # characters _Parser.word() reads as themselves
_DRIVE_WORD = re.compile(r"[A-Za-z]:")   # a Windows drive, as a word starts with it before a `\` (_Parser.word)
_PS_COLON = re.compile(r"-[A-Za-z]+:")   # a PowerShell option's colon, before its value (-Path:~\x)
# a home or drive variable (as _WINDOWS_HOME names them): a word that is only it, before a `\`, has a Windows separator
MAX_FILLED = 16   # the input words xargs -I reads a command of its own for (_home_readings)
_OPTION_LINE = re.compile(r"[ \t]*-")   # the line after a `\` that starts with an option: the command goes on in it
_VARIABLE_WORD = re.compile(r"\$env:\w+|\$\{env:\w+\}|\$home|\$\{home\}|\$userprofile|\$\{userprofile\}|%\w+%", re.I)
# a word of them, or of a backslash and the character it escapes, with no pattern or brace character (nor a `#` first,
# which starts a comment), then a blank and the first character of another (_Parser.simple's run of arguments); a word
# that starts `~\`, `C:\` or `%x%\`, or an option's colon (-Path:) and then one of them, is not one: word() reads its `\`
# as a separator (_DRIVE_WORD, _PS_COLON)
_RUN_WORD = re.compile(r"((?!(?:-[A-Za-z]+:)?(?:~\\|[A-Za-z]:\\|%\w+%\\))(?:[^ \t\n;&|()<>\\'\"$`{*?\[#]|\\[^\n$`])(?:[^ \t\n;&|()<>\\'\"$`{*?\[]|\\[^\n$`])*)[ \t]+"
                       r"(?=[^ \t\n;&|()<>\\'\"$`{*?\[#]|\\[^\n$`])")
_SCREEN_VALUED = frozenset(("-c", "-e", "-h", "-p", "-s", "-S", "-t", "-T", "-Logfile"))   # screen's options with a value
def _screen_options(args, k=0):
    """(the index after screen's options from `k` on, whether one of them is -X). screen reads an option's letters one
    by one (`-qX`, `-dmS s`): c, e, h, p, s, S, t and T take a value (the rest of the bundle, else the next word),
    d, D, r, R and x may be followed by a session's name; -Logfile takes a value, -ls, -list, -wipe, -fn and -fa none."""
    seen = session = False
    while k < len(args):
        a = args[k]
        if a.startswith("-") and a != "-":
            if a in _SCREEN_VALUED:
                k += 1
            elif a not in ("-ls", "-list", "-wipe", "-fn", "-fa"):
                session = False
                for j, ch in enumerate(a[1:], 2):
                    seen |= ch == "X"
                    if ch in "cehpsStT":
                        k += not a[j:]   # (the value is the rest of the bundle, else the next word)
                        session = False
                        break
                    session |= ch in "dDrRx"
                session &= not seen   # (once -X is read, the next word is its command)
        elif not session:
            break
        else:
            session = False
        k += 1
    return k, seen


_ESCAPE, _ESCAPED =re.compile(r"\\(.)"), operator.itemgetter(1)   # (a backslash pair, and the character it escapes)
_BLANKS = re.compile(r"[ \t]+")
# what _Parser.dquote() reads as itself in double quotes and in a heredoc's body: a character, or a backslash before one
# it doesn't escape
_DQ_TEXT = {'"': re.compile(r'(?:[^"\\$`]|\\[^"\\$`\n])+'), None: re.compile(r"(?:[^\\$`]|\\[^\\$`\n])+")}
# the operators bash reads across a deleted backslash-newline
_JOINED = {"&&", "||", ";;", ";&", ";;&", "|&", "<<", "<<-", "<<<", ">>", "<&", ">&", "<>", ">|", "&>", "&>>", "((",
           "<(", ">("}
_REDIR = re.compile(r"(\d*|\{\w+\})(&>>|&>|>>|>&|>\||<<<|<<-|<<|<&|<>|>|<)")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-]")
# a pathname pattern in a word's unquoted text; a ] first in a bracket is one of its characters ([]x], [!]x])
_GLOB = re.compile(r"[*?]|\[[!^]?(?:\][^][]*|[^][]+)\]")
_HOME_WORD = re.compile(r"\$(?:HOME|\{HOME\})")   # the one bare variable the packs name as a word
_HOME_VARIABLE = re.compile(r"\$(?:HOME(?!\w)|\{HOME\})")   # one in a word's text
_DEFAULT = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?[-=?][^{}]*\}")   # a variable with a default, assignment or check
# arithmetic, a subscript, an indirect name or an offset (of a special parameter too: ${@:x}, ${1:x}): bash may
# evaluate a value of the line there (_Parser.word)
_EVALUATES = re.compile(r"\$(?:\(\(|\{(?:!|#?(?:[A-Za-z_]\w*|[@*0-9]+)(?:\[|:(?![-=?+]))))")
# ${X=…}, ${X:=…}, ${X::=…}, ${X[i]:=…}, ${!X=…}; and ${X=…}, ${X:=…}, one whose word the parser may follow (dollar)
_ASSIGNS = re.compile(r"\$\{!?([A-Za-z_]\w*)(?:\[[^]]*\])?:{0,2}=")
_PLAIN_ASSIGN = re.compile(r"\$\{([A-Za-z_]\w*):?=")
_NAME_LIST = re.compile(r"\$\{![A-Za-z_]\w*[@*]\}")   # ${!X@}, ${!X*}: the names of the variables set when it runs
_VALUE_OF = re.compile(r"\$(?:([A-Za-z_]\w*)$|\{([A-Za-z_]\w*)(?:\[[^]]*\])?(?:\}$|:?[-=?]))")


def _value_of(p):
    """The variable expansion `p` is the value of when it is set ($X, ${X}, a default, assignment or check; an element
    of it too, ${X[i]}: any element may be the one a subscript names), or None."""
    m = _VALUE_OF.match(p)
    return m and (m.group(1) or m.group(2))


def _fields(parts):
    """A word's text from its `parts`, each (text, whether bash splits it: an unquoted expansion's value); where one it
    splits has a blank, the tuple of words bash makes of it at IFS's default (a leading or trailing blank ends a word,
    and makes none)."""
    if not any(s and re.search(r"[ \t\n]", t) for t, s in parts):
        return "".join(t for t, _ in parts)
    words, cur = [], ""
    for t, s in parts:
        first, *rest = re.split(r"[ \t\n]+", t) if s else [t]
        cur += first
        for r in rest:
            words += [cur] if cur else []
            cur = r
    return tuple(words + [cur] if cur else words)


# a name arithmetic assigns: X=, X+= and the like, ++X, X-- (_Parser.arith_sets)
# (a name starts after no word character and is followed by one run of blanks: linear on long names and blank runs)
_ARITH_SETS = re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*(?:\[[^]]*\]\s*)?(?:(?:[-+*/%&|^]|<<|>>)?=(?!=)|\+\+|--)|"
                         r"(?:\+\+|--)\s*([A-Za-z_]\w*)")
# the start of "$@", "${@...}" or "${name[@]...}": no word at all when there are no parameters or the array is empty
_ALL_ITEMS = re.compile(r"\$(?:@|\{!?(?:@|[A-Za-z_][A-Za-z0-9_]*(?:\[@\]|@)))")
_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v",
         "\\": "\\", "'": "'", '"': '"', "?": "?"}
# an escape in $'…' as bash 5 reads one (lib/sh/strtrans.c): \x{…} (any hex digits) or 1-2 hex digits, \u 1-4 and \U 1-8,
# 1-3 octal digits, \cX a control character (\c\\ is \c with one backslash), or any one character
_ANSI_ESCAPE = re.compile(r"\\(x\{[0-9A-Fa-f]*\}?|x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|"
                          r"c\\\\|c.|.)", re.S)
# interpreter code is scanned for string or list literals passed to a process-spawning call (with or without
# parentheses: perl's and ruby's `system "x"`), its quoted commands and pipes, and sed's commands (_sed_commands); a
# command the code builds at run time is held (_Parser.runs, shell_calls).
# A call is found by its name (Python's and Node's by the names the code imports them as); a runner or module taken
# as a value is held (an object holding one: `{r: cp.execSync}`, `cp[k]`), and so is a lookup by a name made at run time
# of the kinds _CODE_RUNS lists (JS `process[k]`, `globalThis[k]`, `x.constructor.constructor(…)`)
_CALL = re.compile(r"\b(system|popen|execSync|execFileSync|exec|spawn\w*|run|call|check_call|check_output|Popen|getoutput|"
                   r"shell_exec|passthru|proc_open|os\.execute)(\s*\(\s*|\s+)")
_PY_CALL = re.compile(_CALL.pattern.replace(r"(\s*\(\s*|\s+)", r"(\s*\(\s*)"))   # (Python calls with parentheses)
# Python's process spawners by module, read with the code's own imports (`import subprocess as sp`, `from os import
# system`); code that looks a name up at run time can call any, and is scanned with _CALL as other languages are
_PY_SPAWNERS = {"os": r"system|popen|exec[lv]\w*|spawn\w*|posix_spawnp?|startfile",
                "posix": r"system|popen|exec[lv]\w*|spawn\w*|posix_spawnp?",
                "nt": r"system|popen|exec[lv]\w*|spawn\w*|startfile",
                "subprocess": r"run|call|check_call|check_output|Popen|getoutput|getstatusoutput",
                "pty": r"spawn", "commands": r"getoutput|getstatusoutput",
                "asyncio": r"create_subprocess_shell|create_subprocess_exec"}
_PY_DYNAMIC = re.compile(r"\b(?:getattr|__import__|importlib|import_module|eval|exec|compile|globals|locals|vars|"
                         r"builtins|__builtins__|__dict__|sys\s*\.\s*modules)\b")
_PY_IMPORT = re.compile(r"\bimport\s+([A-Za-z_][\w.]*(?:\s+as\s+\w+)?"
                        r"(?:[ \t]*,[ \t]*[A-Za-z_][\w.]*(?:\s+as\s+\w+)?)*)")
_PY_FROM = re.compile(r"\bfrom\s+(os|posix|nt|subprocess|pty|commands|asyncio)\s+import\s+\(?\s*([\w\s,*]+)")


def _py_calls(code):
    """The pattern _Parser.scan finds Python's process-spawning calls with: each module's spawners under the names the
    code imports it and them as (_py_names); _CALL itself when the code looks names up at run time (getattr,
    __import__, eval …), with its parentheses."""
    return _PY_CALL if _PY_DYNAMIC.search(code) else re.compile(r"(?<![\w.])(%s)(\s*\(\s*)" % "|".join(_py_names(code)))


def _py_taken(code):
    """Whether Python code takes a spawner as a value (`f = os.system`, `map(subprocess.run, …)`: one of _py_names not
    called there) or a process module itself (`o = os`: one it imports, not before its attribute), outside its import
    lines and strings."""
    text = _BLANK_STR["'\""].sub('""', _PY_IMPORT.sub(" ", _PY_FROM.sub(" ", code)))
    modules = sorted({(alias.strip() or mod) for m in _PY_IMPORT.finditer(code) for item in m.group(1).split(",")
                      for mod, _, alias in [item.strip().partition(" as ")] if mod in _PY_SPAWNERS})
    return bool(re.search(r"(?<![\w.])(?:%s)\b(?!\s*\()" % "|".join(_py_names(code)), text) or
                modules and re.search(r"(?<![\w.])(?:%s)\b(?!\s*\.)" % "|".join(map(re.escape, modules)), text))


@functools.lru_cache(maxsize=16)
def _py_names(code):
    """Each spawner of _PY_SPAWNERS as `module.name` under each name the code imports the module as (`import
    subprocess as sp`), and each the code imports by name (`from os import system as s`), as pattern alternatives."""
    names = {m: {m} for m in _PY_SPAWNERS}
    bare = []
    for m in _PY_IMPORT.finditer(code):
        for item in m.group(1).split(","):
            mod, _, alias = item.strip().partition(" as ")
            if mod in names:
                names[mod].add(alias.strip() or mod)
    for m in _PY_FROM.finditer(code):
        for item in m.group(2).replace("\n", " ").split(","):
            name, _, alias = item.strip().partition(" as ")
            if name == "*" or re.fullmatch(_PY_SPAWNERS[m.group(1)], name):
                bare.append(_PY_SPAWNERS[m.group(1)] if name == "*" else re.escape(alias.strip() or name))
    return tuple(f"(?:{'|'.join(map(re.escape, sorted(n)))})\\.(?:{_PY_SPAWNERS[m]})"
                 for m, n in names.items()) + tuple(bare)


# a string literal's opening in interpreter code: Python's prefixes (r, b, u, f and their pairs) and triple quotes,
# JS's template and Perl's, Ruby's and PHP's command backquote; Perl's q(), qq() and qw() (any bracket or mark), Ruby's
# %q(), %Q(), %w(), %W() (any mark) and %() (a bracket: after a value, % is its remainder)
_OPEN = re.compile(r"""([rRbBuUfF]{0,2})('''|\"\"\"|['"`])""")
_PERL_Q = re.compile(r"q([qw]?)\s*([^\w\s=,;)\]}>])")
_RUBY_Q = re.compile(r"%(?=[qQwW][^\w\s]|[(\[{<])([qQwW]?)([^\w\s])")
_PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}


def _delimited(code, k, opening):
    """(body, end) of a quote-like operator's text from `k`, just past its opening delimiter, as Perl and Ruby read it:
    up to the first closing delimiter no backslash escapes, a bracket ((, [, {, <) nesting; None when it never closes."""
    close, depth = _PAIRS.get(opening, opening), 0
    if opening == "\\":
        end = code.find("\\", k)
        return None if end < 0 else (code[k:end], end + 1)
    for m in re.compile(r"\\.|[%s]" % re.escape(opening + close), re.S).finditer(code, k):
        if m.group() == close and not depth:
            return code[k:m.start()], m.end()
        if len(m.group()) == 1:
            depth += 1 if m.group() == opening else -1
    return None


def _quoted(body, opening):
    """A single-quoted literal's text (Perl's q(), Ruby's %q()): a backslash takes only a backslash or its delimiter."""
    return re.sub(r"\\([\\%s])" % re.escape(opening + _PAIRS.get(opening, opening)), r"\1", body)
# a literal's body up to its closing quote, on its line (a template's across lines)
_BODY = {q: re.compile(r"(?:\\.|[^\\%s\n])*%s" % (q, q), re.S) for q in "'\""}
_BODY["`"] = re.compile(r"(?:\\.|[^\\`])*`", re.S)
# where a value it interpolates may hold quotes of its own (Ruby's "#{…}", a Python f-string's {…}), up to a close on
# the line (a brace without one is text: the alternatives don't overlap, so a literal that never closes stays linear)
_BODY_BRACED = {(k, q): re.compile(r"(?:\\.|%s|[^\\%s\n%s])*%s" % (alts, q, mark, q))
                for k, mark, alts in (("ruby", "#", r"#\{[^}\n]{0,200}\}|#(?!\{[^}\n]{0,200}\})"),
                                      ("python", "{", r"\{[^}\n]{0,200}\}|\{(?![^}\n]{0,200}\})"))
                for q in "'\""}
# a backslash escape as the C-like languages read one (JS, Perl, Ruby, PHP, Lua, awk): \x and \u forms, an octal run
# (Lua's decimal), a control character (\cX), a backslash-newline, or any one character
_C_ESCAPE = re.compile(r"\\(x\{[0-9A-Fa-f]+\}|x[0-9A-Fa-f]{1,2}|u\{[0-9A-Fa-f]+\}|u[0-9A-Fa-f]{4}|[0-9]{1,3}|c.|.)",
                       re.S)
_C_CONTROLS = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "s": " ",
               "\n": ""}
# where a double-quoted literal takes a value made at run time, after an escape (\\.: `\$x` is text): JS's ${…},
# Ruby's #{…}, #@x and #$x (any global: #$1, #$;), PHP's $name and {$…}, and each of Perl's: $ before anything
# but its end (a name after blanks, $1, $&, ${…}, ${\ …}), @ before a name, @{…}, @$, @- or @+, each with its
# subscripts (bounded, so the scan stays linear: `${` or `@{` alone is one when its close is further)
_PERL_SUBSCRIPTS = r"(?:(?:->)?(?:\[[^\]\n]{0,200}\]|\{[^}\n]{0,200}\}))*"
_INTERPOLATE = {k: re.compile(r"\\.|" + v, re.S) for k, v in {
    "node": r"\$\{[^}]*\}", "ruby": r"#\{(?:[^}]*\}|.*)|#@@?\w+|#\$(?:\w+|-\w|[^\w\s])",
    "perl": r"\$\s*(?:\{[^}\n]{0,200}\}|\{|\^\w|[\w:]+|[^\s\w])" + _PERL_SUBSCRIPTS +
            r"|@(?:\{[^}\n]{0,200}\}|\{|\$[\w:]*|[\w:]+|[-+])" + _PERL_SUBSCRIPTS,
    "php": r"\{\$[^}]*\}|\$[A-Za-z_]\w*(?:->\w+|\[[^\]]*\])*"}.items()}
# what a value the code makes at run time reads as in shell text: a variable no line gives (_Parser reads it as any)
UNKNOWN = "${_tk_value}"


def _c_unescape(kind, body):
    """`body` with the escapes of a C-like language decoded (Lua's \\ddd is decimal, the others' octal)."""
    def one(m):
        e = m.group(1)
        if e[0] in "xu" and len(e) > 1:
            v = int(e[1:].strip("{}"), 16)
            return chr(v) if v < 0x110000 else ""
        if e[0].isdigit():
            return chr(int(e) & 0xFF) if kind == "lua" else chr(int(e, 8) & 0xFF) if set(e) <= set("01234567") else e
        if e[0] == "c" and len(e) > 1 and kind in ("perl", "ruby"):
            return chr(ord(e[1].upper()) & 0x1F)
        return _C_CONTROLS.get(e, e)
    return _C_ESCAPE.sub(one, body)


_PY_ESC = re.compile(r"\\([0-7]{1,3}|.)", re.S)


def _py_escape(m, known, wide):
    """An escape Python warns about, written as what Python makes of it, so decoding it neither warns nor fails under
    `-W error` (an unknown `\\X` is the backslash and X; an octal over 0o377 is that character, or its low byte)."""
    e = m[1]
    if e[0] in "01234567":
        v = int(e, 8)
        return m[0] if v <= 0o377 else "\\U%08x" % v if wide else "\\x%02x" % (v & 0xFF)
    return m[0] if e in known else "\\" + m[0]


def _py_value(prefix, quote, body):
    """A Python literal's text as Python makes it (bytes read as Latin-1), else `body` as written. Escapes Python warns
    about are rewritten first, so the text never depends on the reading process's warning filters."""
    if "\\" not in body and "\r" not in body:   # no escape and no newline Python rewrites: the text is the body
        return body
    p = prefix.lower()
    text = body if "r" in p else _PY_ESC.sub(
        lambda m: _py_escape(m, "\n\r\\'\"abfnrtvx" + ("" if "b" in p else "NuU"), "b" not in p), body)
    try:
        v = ast.literal_eval(prefix + quote + text + quote)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return body
    return v.decode("latin-1") if isinstance(v, bytes) else v if isinstance(v, str) else body


def _string_at(kind, code, k, charge):
    """(pieces, end) of the string literal at `k` in code of `kind`: its text with its escapes decoded as the language
    decodes them, and None for each value it interpolates at run time (an f-string's {…}, a template's ${…}, Ruby's
    #{…}, Perl's and PHP's $x in double quotes, a command's output: Perl's, Ruby's and PHP's backquote); None when no
    literal starts there. `charge(n)`: the parse's budget, spent on what a literal that never closes read."""
    q = (kind == "perl" and (k == 0 or not (code[k - 1].isalnum() or code[k - 1] in "_$@%")) and _PERL_Q.match(code, k)
         or kind == "ruby" and _RUBY_Q.match(code, k))
    if q:
        letter, opening = q.groups()
        got = _delimited(code, q.end(), opening)
        if got is None:
            charge(len(code) - k)
            return None
        body, end = got
        if letter in ("w", "W"):   # (a word list: its words, one blank apart)
            body = " ".join(body.split())
        single = letter in ("", "w") if kind == "perl" else letter in ("q", "w")
        return [_quoted(body, opening)] if single else _decoded(kind, '"', body), end
    m = _OPEN.match(code, k)
    if not m:
        return None
    pre, quote = m.group(1).lower(), m.group(2)
    if (pre or len(quote) == 3) and kind != "python" or quote == "`" and kind not in ("node", "perl", "ruby", "php"):
        return None
    if len(quote) == 3:
        end = code.find(quote, m.end())
        if end < 0:
            charge(len(code) - k)
            return None
        body, after = code[m.end():end], end + 3
    else:
        braced = (kind, quote) if kind == "ruby" and quote == '"' or kind == "python" and "f" in pre else None
        b = (_BODY_BRACED[braced] if braced else _BODY[quote]).match(code, m.end())
        if not b:
            nl = code.find("\n", k)
            charge((len(code) if nl < 0 else nl) - k)
            return None
        body, after = code[m.end():b.end() - 1], b.end()
    if kind == "python":
        if "f" not in pre:
            return [_py_value(pre, quote, body)], after
        plain = pre.replace("f", "")
        # (a { that doesn't close here holds a quote of its own: the rest is a value made at run time)
        cut = re.search(r"(?<!\{)\{[^{}]*$", body)
        body, rest = (body[:cut.start()], True) if cut else (body, False)
        return [{"{{": "{", "}}": "}"}.get(p, None if p[:1] == "{" else _py_value(plain, quote, p))
                for p in re.split(r"(\{\{|\}\}|\{[^{}]*\})", body) if p] + [None] * rest, after
    if quote == "`" and kind != "node":   # (what the command prints: _Parser.quoted_runs reads the command)
        return [None], after
    return _decoded(kind, quote, body), after


def _decoded(kind, quote, body):
    """A non-Python literal's pieces (_string_at): single quotes in Perl, Ruby and PHP take only \\\\ and \\'."""
    if quote == "'" and kind in ("perl", "ruby", "php"):
        return [re.sub(r"\\([\\'])", r"\1", body)]
    rx, out, at = _INTERPOLATE.get(kind) if (quote == "`" if kind == "node" else quote != "'") else None, [], 0
    for m in rx.finditer(body) if rx else ():
        if m.group()[0] != "\\":
            out += [_c_unescape(kind, body[at:m.start()]), None]
            at = m.end()
    return out + [_c_unescape(kind, body[at:])]


def _literal_start(kind, code, i, k):
    """Whether a literal may start at `i` (not inside a name: `sub"x"` isn't one); `k`: where the text read starts."""
    if code[i] in "'\"`":
        return True
    return (i == k or not (code[i - 1].isalnum() or code[i - 1] == "_")) and (
        code[i] in "rRbBuUfF" and kind == "python" or code[i] == "q" and kind == "perl" or
        code[i] == "%" and kind == "ruby")


# a run of characters at which no literal starts, and no quote or backslash, which _arg_text and _literals take in one
# step: a prefix letter after a word character is inside a name (_literal_start; `\w` is isalnum() or `_`), and one
# not before a quote (after at most one more: _OPEN) starts none
_NO_LITERAL = {"python": re.compile(r"""(?:[^'"`\\rRbBuUfF]|(?<=\w)[rRbBuUfF]|[rRbBuUfF](?![rRbBuUfF]*['"`]))+"""),
               "perl": re.compile(r"""(?:[^'"`\\q]|(?<=\w)q)+"""), "ruby": re.compile(r"""(?:[^'"`\\%]|(?<=\w)%)+""")}
_NO_LITERAL_OTHER = re.compile(r"""[^'"`\\]+""")
_NESTING = re.compile(r"[()\[\]{}]")
# a run of characters _skip_value passes over: no quote, closing bracket or comma, nor a stop (each is among `)];` and
# newline)
_VALUE_RUN = re.compile(r"""[^'"`)\]},;\n]+""")


def _skip_value(kind, code, k, stops, charge):
    """Where the argument at `k` ends: the next `,` or stop character outside brackets and string literals (a quote that
    doesn't close on its line skips the line, so the scan stays linear)."""
    depth = 0
    while k < len(code):
        if m := _VALUE_RUN.match(code, k):
            depth += sum(map(m.group().count, "([{"))
            k = m.end()
            continue
        ch = code[k]
        if ch in "'\"`":
            lit = _string_at(kind, code, k, charge)
            k = lit[1] if lit else len(code) if (nl := code.find("\n", k)) < 0 else nl
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth:
            depth -= 1
        elif depth == 0 and (ch == "," or ch in stops):
            return k
        k += 1
    return k


_COMMENT = re.compile(r"[ \t\n]*(?:(?:#|//)[^\n]*)?")


def _blank_end(code, k, stops):
    """Past the blanks and comments (`#` or `//` to the end of its line) at `k`; a newline in `stops` ends there."""
    end = _COMMENT.match(code, k).end()
    return code.index("\n", k) if "\n" in stops and "\n" in code[k:end] else end


_EXECUTABLE = re.compile(r"sys\.executable")
_KEYWORD = re.compile(r"[A-Za-z_]\w*\s*=(?!=)|\*\*|\{")
# a %-format's and .format()'s placeholders (%% and {{ }} are their characters)
_FORMAT = {"%": re.compile(r"%%|%(?:\([^)]*\))?[-#0 +]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[a-zA-Z]"),
           "{": re.compile(r"\{\{|\}\}|\{[^{}]*\}")}
# a value the code takes from the home folder: the home itself (os.path.expanduser's word, Path.home(), $HOME's
# readers in Python, JS, Perl and Ruby)
_HOME_EXPR = re.compile(r"""(?:os\.path\.expanduser|File\.expand_path|(?:pathlib\.)?Path)\(\s*(['"])(~[^'"]*)\1\s*\)"""
                        r"""(?:\.expanduser\(\))?|(?:pathlib\.)?Path\.home\(\)|os\.homedir\(\)|process\.env\.HOME|"""
                        r"""os\.(?:environ\.get|getenv)\(\s*(['"])HOME\3\s*\)|(?:os\.environ|ENV)\[\s*(['"])HOME\4\s*\]|"""
                        r"""\$ENV\{\s*['"]?HOME['"]?\s*\}|Dir\.home|require\(\s*(['"])os\5\s*\)\.homedir\(\)""")


def _arg_text(kind, code, k, end, charge):
    """The argument code[k:end] as text pieces (_string_at's), or None when it holds no literal: its literals at its top
    level decoded and joined (side by side, by +, or Perl's and PHP's .), each other operand among them None (a value
    made at run time), a %-format's or .format()'s placeholders None, a method or subscript on it (`"cmd".strip()`) the
    text itself, and a home folder's reader (_HOME_EXPR) its path. False for text no expression makes, a quote or a
    backslash outside a literal (a call's name found inside a string: `"… call again (…\\'s"`)."""
    pieces, run, depth, fmt, saw, i = [], [], 0, None, False, k
    plain = _NO_LITERAL.get(kind, _NO_LITERAL_OTHER)

    def operand(trailing):   # the text between literals: a joiner, a format, a method, or a value made at run time
        nonlocal fmt, saw
        text = "".join(run).strip()
        run.clear()
        # (Ruby's `*%w(a b)` spreads a literal's words as arguments; Lua joins with ..)
        if not text or text == "+" or text == "." and kind in ("perl", "php") or text == ".." and kind == "lua" or \
                text == "*" and kind == "ruby" and not saw:
            return False
        if saw and (text[0] == "%" or text.startswith(".format(")):
            fmt = text[0] if text[0] == "%" else "{"
            return True
        if home := _HOME_EXPR.fullmatch(text.strip("+. ")):
            pieces.append(home.group(2) or "$HOME")
            saw = True
            return False
        # (a method or subscript on it; Perl's, PHP's and Lua's . or .. joins a value: `"ls " . $d`)
        if not (saw and trailing and text[0] in ".[" and not (text[0] == "." and kind in ("perl", "php", "lua"))):
            pieces.append(None)
        return False
    while i < end:
        c = code[i]
        if _literal_start(kind, code, i, k) and (lit := _string_at(kind, code, i, charge)) is not None:
            if depth:
                run.append(code[i:lit[1]])
            elif operand(False):
                break
            else:
                pieces += lit[0]
                saw = True
            i = lit[1]
            continue
        if c in "'\"`\\":
            return False
        if i > k and (m := plain.match(code, i, end)):
            for b in _NESTING.findall(m.group()):
                depth = depth + 1 if b in "([{" else depth - (depth > 0)
            run.append(m.group())
            i = m.end()
            continue
        depth += c in "([{"
        depth -= depth > 0 and c in ")]}"
        run.append(c)
        i += 1
    else:
        operand(True)
    if not saw:
        return None
    out = []
    for p in pieces:
        at = 0
        for m in _FORMAT[fmt].finditer(p) if fmt and p is not None else ():
            out += [p[at:m.start()], {"%%": "%", "{{": "{", "}}": "}"}.get(m.group())]
            at = m.end()
        out.append(p if p is None or not fmt else p[at:])
    merged = []
    for p in out:
        if p is not None and merged and merged[-1] is not None:
            merged[-1] += p
        elif p != "":
            merged.append(p)
    return tuple(merged) or ("",)


def _text_of(pieces):
    """Shell text from an argument's pieces: a value made at run time is an unknown variable there (UNKNOWN)."""
    return "".join(UNKNOWN if p is None else p for p in pieces)


def _call_args(kind, code, i, paren, charge):
    """A call's arguments from `i` (after its `(`, or its name for one without parentheses: Perl's and Ruby's `system
    "cmd"`, which ends at a `;` or newline), and where they end: each a tuple of text pieces (_arg_text: a literal, or
    an expression holding one; sys.executable is python), a list of those for a list or tuple (an element without a
    literal: a value made at run time, (None,)), or None for any other argument; keyword arguments and an options
    object ({stdio: …}) left out. `charge(n)`: the parse's budget, spent on what a quote that never closes read."""
    items, k, stops = [], i, ")" if paren else ";\n"
    while True:
        k = _blank_end(code, k, stops)
        if k >= len(code) or code[k] in stops:
            return items, k
        start, end = k, _skip_value(kind, code, k, stops, charge)
        item = ...
        if _EXECUTABLE.fullmatch(code[k:end].strip()):
            item = ("python",)
        elif code[k] in "[(" and code[k:end].rstrip()[-1:] in "])":
            item, e, close = [], k + 1, code[k:end].rstrip()[-1]
            while (e := _blank_end(code, e, "")) < end and code[e] != close:
                ee = _skip_value(kind, code, e, close, charge)
                text = code[e:ee].strip()
                item.append(("python",) if _EXECUTABLE.fullmatch(text) else (None,) if text[:1] == "*" else
                            (None,) if (words := _arg_text(kind, code, e, ee, charge)) is None else words)
                e = ee + (code[ee:ee + 1] == ",")
            if False in item:   # (no list: text no expression makes)
                item = None
            elif code[k] == "(" and len(item) == 1 and "," not in code[k:end]:   # (x): an expression, not a tuple
                item = item[0]
        elif not _KEYWORD.match(code, k):
            item = _arg_text(kind, code, k, end, charge) or None
        k = end
        if item is not ...:
            items.append(item)
        k += k < len(code) and code[k] == ","
        if k == start:
            return items, k


def _literals(kind, code, charge):
    """The text of each string literal in `code`, in order (_string_at's pieces as shell text)."""
    k, plain = 0, _NO_LITERAL.get(kind, _NO_LITERAL_OTHER)
    while k < len(code):
        if _literal_start(kind, code, k, 0) and (lit := _string_at(kind, code, k, charge)) is not None:
            yield _text_of(lit[0])
            k = lit[1]
        else:
            k = m.end() if (m := plain.match(code, k)) else k + 1


_STR = re.compile(r"""(['"])((?:\\.|(?!\1)[^\\\n])*)\1""")
# a string literal to blank (a name in a string is no use of it): one that never closes runs to its line's end, so a
# line of quotes is read once (every stop of the run is a close: no backing off), awk's double-quoted ones too
_BLANK_STR = {"'\"": re.compile(r"""(['"])(?:\\.|\\(?=\n|$)|(?!\1)[^\\\n])*(?:\1|(?=\n)|$)"""),
              '"': re.compile(r'"(?:\\.|\\(?=\n|$)|[^"\\\n])*(?:"|(?=\n)|$)')}
_AWK_STRING = re.compile(r'"((?:\\.|[^"\\\n])*)"')


def _awk_pipes(code):
    """(command, whether a print writes into it) of each pipe in awk code, outside its string literals: "cmd" | getline,
    and print | "cmd" (|& too: gawk's coprocess; not \\| or ||)."""
    spans = list(_AWK_STRING.finditer(code))
    for k, m in enumerate(spans):
        if re.match(r"\s*\|\s*getline\b", code[m.end():m.end() + 64]):
            yield m.group(1), False
        if re.search(r"(?<![\\|])\|&?\s*$", code[spans[k - 1].end() if k else 0:m.start()]):
            yield m.group(1), True


# Perl's and Ruby's calls that run a command (_Parser.run_words: a shell line, or a program and its words; Perl's
# `system { "prog" } LIST` takes the program from its block; each argument of Ruby's Open3.pipeline* is one)
_RUN_NAMES = {"perl": r"system|exec|readpipe",
              "ruby": r"system|exec|spawn|popen[23]?e?|capture[23]e?|pipeline(?:_rw|_r|_w|_start)?"}
_RUNS = {k: re.compile(r"\b(%s)\b%s" % (v, r"|\.\s*(`)(?=\s*\()" * (k == "ruby")))
         for k, v in _RUN_NAMES.items()}   # (and Ruby's Kernel.`(…))
# a call that runs its argument as the program's own code: Perl's eval of a string (not of a block), Ruby's eval,
# instance_eval, class_eval, module_eval (not a variable: `print $eval;`), Python's exec and eval (and the standard
# library's runners of a code string: cProfile's, profile's and pdb's run, timeit's; runpy's, whose literal is read
# as code too, a path or module name harmlessly), Node's eval, Function
# and vm's, PHP's eval, Lua's load and loadstring; and Ruby's call of a method by its name (send, __send__, public_send)
_EVALS = {"perl": re.compile(r"(?<![$@\w])eval\b"), "ruby": re.compile(r"\b(?:instance_|class_|module_)?eval\b"),
          "python": re.compile(r"(?<![\w.])(?:exec|eval)\b|\b(?:cProfile|profile|pdb)\s*\.\s*run(?:eval|ctx)?\b|"
                               r"\btimeit\s*\.\s*(?:timeit|repeat|Timer)\b|\brunpy\s*\.\s*run_(?:path|module|code)\b"),
          "php": re.compile(r"(?<![\w>:$])eval\b"),
          "node": re.compile(r"(?<![\w.$])(?:eval|Function)\b|\bvm\s*\.\s*(?:run\w*|compileFunction|Script)\b"),
          "lua": re.compile(r"(?<![\w.:])(?:load|loadstring)\b")}
# code a program runs that no eval call names: Perl's s///ee (its replacement evaluated as code, then run: _perl_ee)
# and a pattern's code block ((?{…}), (??{…}), (*{…}); `use re "eval"`, under which a pattern made at run time may
# hold one); Ruby's ERB template; Python's getattr, vars or __dict__ of a process module, globals() and locals(), and
# __import__ or import_module of one or of a name made at run time, a native library ctypes or cffi loads (libc's
# system), runpy's runs (a literal's are read as code:
# _EVALS), the deserialisers that run code (pickle, marshal, dill, yaml.load but its safe loaders); Node's require or
# import of a name it makes (any but a literal), process.binding, and a property computed on process, vm, globalThis,
# global, module or require, or a constructor's constructor (Function), Deno or Bun subscripted with a value, and
# their runners taken as values (`const c = Deno.Command`, `Bun.$` not run); Ruby's Erubi, Erubis and Tilt templates; PHP's
# function named by a value (`$f(…)`, call_user_func, create_function), preg_replace with /e (or a pattern it makes),
# assert of a string; Lua's _G, os or io indexed (`os[n](c)`): held, with what they may run read loose
_CODE_RUNS = {"perl": re.compile(r"\((?:\?\??|\*)\{|\buse\s+re\b[^;\n]{0,64}\beval\b"),
              "ruby": re.compile(r"\bERB\s*\.\s*new\b|\b(?:Erubis?|Tilt)\s*(?:::|\.)"),
              "python": re.compile(r"\b(?:getattr|vars)\s*\(\s*(?:os|subprocess|pty|commands|asyncio|posix|nt)\b|"
                                   r"\b(?:os|subprocess|pty|commands|asyncio|posix|nt)\s*\.\s*__dict__|"
                                   r"\b(?:globals|locals)\s*\(\s*\)|"
                                   r"(?:\b__import__|\bimport_module)\s*\(\s*(?!['\"](?!(?:os|subprocess|pty|commands|"
                                   r"asyncio|posix|nt)['\"])\w+['\"])|"
                                   r"\b(?:pickle|cPickle|_pickle|marshal|dill)\s*\.\s*(?:loads?|Unpickler)\b|"
                                   r"\b(?:CDLL|PyDLL|WinDLL|OleDLL|LoadLibrary|dlopen)\s*\(|"
                                   r"\bctypes\s*\.\s*(?:cdll|pydll|windll|oledll)\b|"
                                   r"\byaml\s*\.\s*(?:unsafe_load|full_load)(?:_all)?\b|"
                                   r"\byaml\s*\.\s*load(?:_all)?\s*\((?![^)\n]{0,200}\b(?:C?SafeLoader|BaseLoader)\b)"),
              "node": re.compile(r"(?<![\w.$])(?:require|import)\s*\(\s*(?![\"'`][\w@./:-]*[\"'`]\s*\))|"
                                 r"\bprocess\s*(?:\.\s*|\[\s*[\"'`])(?:binding|_linkedBinding)\b|"
                                 r"\b(?:process|vm|globalThis|global|module|require|child_process)\s*\[\s*"
                                 r"(?![\"'`][\w$]*[\"'`]\s*\])|\bconstructor\s*(?:\.\s*constructor\b|\[)|"
                                 r"\b(?:Deno|Bun)\s*\[\s*(?![\"'`][\w$]*[\"'`]\s*\])|\bDeno\s*\.\s*(?:Command|run)\b(?!\s*\()|"
                                 r"\bBun\s*\.\s*(?:spawn(?:Sync)?\b(?!\s*\()|\$(?!\s*`))"),
              "php": re.compile(r"(?<![\w>:])\$\w+\s*\(|\b(?:call_user_func(?:_array)?|create_function)\s*\(|"
                                r"\bpreg_replace\s*\(\s*(?:(['\"])[^'\"\n]{0,500}?[^\w\s\\'\"][a-zA-Z]*e[a-zA-Z]*\1|(?!['\"]))|"
                                r"\bassert\s*\(\s*(?:['\"]|\$\w+\s*[,)])"),
              "lua": re.compile(r"\b(?:_G|os|io)\s*\[")}
_PERL_S = re.compile(r"(?<![\w$@%&*])s(?=[^\w\s]|\s+\S)")
_SEND = re.compile(r"\b(?:__send__|public_send|send)\b")
_SYMBOL = re.compile(r"""\s*(?::(?:(["'])(\w+[?!]?|`)\1|(\w+[?!]?|`))|(["'])(\w+[?!]?|`)\4)\s*""")
# a command runner taken by reference, which the code may call with anything: Perl's \&CORE::system, Ruby's
# method(:system), alias_method or alias of one
_TAKEN = {"perl": re.compile(r"\\\s{0,8}&\s{0,8}(?:CORE::)?(?:system|exec|readpipe)\b"),
          "ruby": re.compile(r"\b(?:(?:public_|instance_)?method\b|alias_method\b[\s(]{0,8}\S{1,64}[\s,]{1,8}|"
                             r"alias\s{1,8}\S{1,64}\s{1,8})[\s(]{0,8}:?[\"']?(?:%s|`)(?![\w?!])" % _RUN_NAMES["ruby"])}
# a here-doc run as a command (Perl's and Ruby's <<`EOC`)
_HEREDOC_RUN = re.compile(r"<<[-~]?\s*`")
# where a call's arguments start (_call_open): `name(`; else, after blanks, one that starts a value (a quote, a
# quote-like literal, a sigil, Perl's block, a here-doc, a list; in Ruby a name the statement ends after, or that a
# subscript, method or call follows; in Perl a function its arguments or the statement's end follow: `system join
# "", …`, `system shift`), so a word in prose (`"file system ok"`) is no call
_PAREN = re.compile(r"\s*\(")
_ARG_START = {"perl": re.compile(r"""[ \t]+(?=["'`$@\\&{]|<<|q[qwx]?\s*[^\w\s=,;)\]}>]|"""
                                 r"""[A-Za-z_]\w*(?:::\w+)*[ \t]*(?:[("'$@{;})]|$))"""),
              "ruby": re.compile(r"""[ \t]+(?=["'`$@*%:\[]|<<|(?!(?:do|end|if|unless|while|until|then|and|or|not|"""
                                 r"""rescue)\b)[A-Za-z_]\w*[?!]?[ \t]*(?:$|[;\n)}\].(\[]))""")}
# Perl's open and IO::File->new; Ruby's open (read as Perl's 2-argument open's text) and IO.read and its kin, whose
# text with a leading | runs it
_OPENS = {"perl": re.compile(r"\b(open|IO::File\s*->\s*new)\b\s*(\(?)"),
          "ruby": re.compile(r"\b(open|IO\s*\.\s*(?:read|readlines|foreach|write|binread|binwrite))\b(?![?!])\s*(\(?)")}
# (Ruby's opens that may run a command: open, Kernel.open, URI.open and IO's; not File.open: the receiver before it)
_KERNEL_OPEN = re.compile(r"(?:^|[^\w.:$@]|\b(?:Kernel|URI)\s*\.\s*)$")
_PERL_QX = re.compile(r"(?<![\w$@])qx(?!\w)")
# Perl's IPC modules' runners, read where the code names IPC::: the command starts after IPC::Open2's open2 and
# IPC::Open3's open3 handles (_PERL_IPC_AT), at IPC::Cmd's `command =>`, else first (IPC::Cmd's run and run_forked,
# IPC::Run's run, start and harness, IPC::System::Simple's capture, capturex, systemx and runx)
_PERL_IPC = re.compile(r"\b(open2|open3|run_forked|run|start|harness|capturex?|systemx|runx)\b")
_PERL_IPC_AT = {"open2": 2, "open3": 3}
_IPC_COMMAND = re.compile(r"\bcommand\s*=>\s*")
# the calls of Python's (_py_calls), Node's (_node_calls), PHP's, Lua's and awk's code that run a command (_Parser.
# shell_calls): PHP's by name (not a method: `$pdo->exec(…)` runs SQL), Lua's os.execute and io.popen (a string after
# the name is its argument: `os.execute"ls"`), awk's system; of Python's that code looks up at run time (_PY_CALL) the
# ones that run a shell: os.system and popen, getoutput, create_subprocess_shell, any with shell=True
_SHELL_CALLS = {"php": re.compile(r"(?<![\w>:$])(system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\("),
                "lua": re.compile(r"\b(os\s*\.\s*execute|io\s*\.\s*popen)\s*(\(|(?=[\"']))"),
                "awk": re.compile(r"\b(system)\s*\(")}
_PY_SHELL = re.compile(r"system|popen[234]?|getoutput|getstatusoutput|create_subprocess_shell")
_PYDOC_PAGER = re.compile(r"\bpydoc\s*\.\s*(?:pipepager|pipe|tempfilepager)\s*\(")   # (text, the shell line)
_PHP_INCLUDE = re.compile(r"\b(?:include|require)(?:_once)?\b\s*(\(?)")
# Deno's and Bun's process calls: Deno.Command(program, {args: […]}), Deno.run({cmd: […]}), Bun.spawn(list or {cmd: […]})
_OPTION_RUNS = re.compile(r"\b(?:Deno\s*\.\s*(Command|run)|Bun\s*\.\s*spawn(?:Sync)?)\s*\(")
_BUN_NAMES = re.compile(r"""(?:const|let|var)\s*\{([^}]{0,500})\}\s*=\s*Bun\b|import\s*\{([^}]{0,500})\}\s*from\s*['"]bun['"]""")


def _option_list(code, start, end, key, charge):
    """The items of an options object's `key: […]` in code[start:end] (Deno's and Bun's), or None: no such list."""
    m = re.compile(r"\b%s\s*:\s*\[" % key).search(code, start, end)
    got = m and _delimited(code, m.end(), "[")
    return _call_args("node", got[0], 0, True, charge)[0] if got else None


def _bun_shell(code):
    """The pattern of Bun's shell run as a tagged template, up to its backquote: Bun.$`…`, and $ under each name the
    code takes it as (`const { $ } = Bun`, `import { $ as sh } from "bun"`), each once."""
    names = set()
    for m in _BUN_NAMES.finditer(code):
        for item in (m.group(1) or m.group(2)).split(","):
            name, alias = (re.split(r"\s*(?::|\bas\b)\s*", item.strip(), maxsplit=1) + [""])[:2]
            if name == "$":
                names.add(re.escape(alias or "$"))
    named = r"(?<![\w$.])(?:%s)" % "|".join(sorted(names)) if names else "(?!)"
    return re.compile(r"(?:Bun\s*\.\s*\$|%s)\s*`" % named)
# a runner PHP or Lua code takes as a value: PHP's name of one as a string (`$f = 'system'`,
# call_user_func('exec', …)), Lua's os.execute or io.popen not called (`local f = os.execute`), or os or io itself
# (`local o = os`)
_SHELL_TAKEN = {"php": re.compile(r"""['"](?:system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec)['"]"""),
                "lua": re.compile(r"\b(?:os\s*\.\s*execute|io\s*\.\s*popen)\b(?!\s*[(\"'])|(?<![\w.])(?:os|io)\b(?!\s*[.\[:])")}
_SHELL_TRUE = re.compile(r"\bshell\s*=\s*True\b")
# Node's child_process: the module (require or import, node: too) and the names the code gives it or its functions
_NODE_CP = r"""(?:require|import)\s*\(\s*(['"`])(?:node:)?child_process\1\s*\)"""
_NODE_RUNNERS = r"exec|execSync|execFile|execFileSync|spawn|spawnSync|fork"
_NODE_MODULES = (re.compile(r"(?:const|let|var)\s+([\w$]+)\s*=\s*(?:await\s+)?" + _NODE_CP.replace(r"\1", r"\2")),
                 re.compile(r"""import\s+(?:\*\s+as\s+)?([\w$]+)\s*(?:,\s*\{[^}]{0,500}\}\s*)?from\s*(['"])"""
                            r"(?:node:)?child_process\2"))
_NODE_NAMES = (re.compile(r"(?:const|let|var)\s*\{([^}]{0,500})\}\s*=\s*(?:await\s+)?" +
                          _NODE_CP.replace(r"\1", r"\2")),
               re.compile(r"""import\s+(?:[\w$]+\s*,\s*)?\{([^}]{0,500})\}\s*from\s*(['"])(?:node:)?child_process\2"""))
_NODE_ANY = re.compile(r"(?<![\w$])[\w$]+\s*\(")   # (any call: _node_calls past 32 names)


@functools.lru_cache(maxsize=16)
def _node_names(code):
    """(the names Node code gives the child_process module, the names it gives its runners) as pattern alternatives
    (`const cp = require("child_process")`, `import * as cp from "node:child_process"`; `const { exec: run } = …`,
    `import { exec as run } from …`), or None for code that names no child_process."""
    if "child_process" not in code:
        return None
    modules, names = {re.escape(m.group(1)) for rx in _NODE_MODULES for m in rx.finditer(code)}, set()
    for m in (m for rx in _NODE_NAMES for m in rx.finditer(code)):
        for item in m.group(1).split(","):   # (`exec`, `exec: run`, `exec as run`)
            name, alias = (re.split(r"\s*(?::|\bas\b)\s*", item.strip(), maxsplit=1) + [""])[:2]
            if re.fullmatch(_NODE_RUNNERS, name):
                names.add(re.escape(alias or name))
    return sorted(modules), sorted(names)


def _node_calls(code):
    """The pattern _Parser.shell_calls finds Node's child_process calls with: its module's runners by each name the code
    gives the module (and `require("child_process").exec(…)`), and each runner it takes under its own name; None for
    code that names no child_process. Past 32 names, any call: their alternation would make the scan slow.
    lean: a program naming child_process more than 32 ways is read as if every call ran a command (held where one's
    first argument isn't a literal); read them by name if real code ever does"""
    if (found := _node_names(code)) is None:
        return None
    modules, names = found
    if len(modules) + len(names) > 32:
        return _NODE_ANY
    return re.compile(r"(?:(?:%s)\s*\.\s*(?:%s)\b|(?<![\w.$])(?:%s)\b)\s*\(" % (
        "|".join([_NODE_CP, *modules]), _NODE_RUNNERS, "|".join(names) or "(?!)"))


def _node_taken(code):
    """Whether Node code takes child_process or one of its runners as a value: a runner of it not called (`const f =
    cp.execSync`, `[c].map(execSync)`: a bare name not before `(`, `:`, `,`, `}` or `as`, where a declaration names
    it), the module itself passed on (an alias not before its attribute, `=`, `from` or `, {`), or a require of it
    that no declaration makes; a name in a string is no use of it. Past 32 names: as _node_calls."""
    if (found := _node_names(code)) is None:
        return False
    modules, names = found
    if len(modules) + len(names) > 32:
        return True
    declared = sum(len(rx.findall(code)) for rx in (_NODE_MODULES[0], _NODE_NAMES[0]))
    if len(re.findall(_NODE_CP + r"(?!\s*\.)", code)) > declared:
        return True
    text = _BLANK_STR["'\""].sub('""', code)
    return bool(re.search(r"(?:%s)\s*\.\s*(?:%s)\b(?!\s*\()" % ("|".join([_NODE_CP, *modules]), _NODE_RUNNERS), code) or
                names and re.search(r"(?<![\w.$])(?:%s)\b(?!\s*(?:[(:,}]|as\b))" % "|".join(names), text) or
                modules and re.search(r"(?<![\w.$])(?:%s)\b(?!\s*(?:\.|=(?!=)|from\b|,\s*\{))" % "|".join(modules),
                                      text))


def _awk_computed_pipe(code):
    """Whether awk code pipes out of or into a command it makes at run time (`c | getline`, `print | c`; |& too):
    its strings read as empty (`print "a|b"` has no pipe), a print's statement up to its `;`, newline or `}`."""
    text, end = _BLANK_STR['"'].sub('""', code), 0
    for m in re.finditer(r"(?<!\|)\|&?(?!\|)\s*getline\b", text):
        if not text[:m.start()].rstrip().endswith('"'):
            return True
    for m in re.finditer(r"\bprintf?\b", text):
        if m.start() < end:
            continue
        stop = re.compile(r"[;\n}]").search(text, m.end())
        end = stop.start() if stop else len(text)
        pipe = re.compile(r"(?<!\|)\|&?(?!\|)").search(text, m.end(), end)
        if pipe and not text[pipe.end():end].lstrip().startswith('"'):
            return True
    return False


def _perl_ee(code, charge):
    """Whether Perl code has an s/// that evaluates its replacement as code twice or more (`s/x/$c/ee`: the text the
    first evaluation makes is run as code): each s and its delimiters as _delimited reads them (a bracketed pattern's
    replacement has a bracket of its own, after blanks), then its flags."""
    for m in _PERL_S.finditer(code):
        k = _QX_BLANKS.match(code, m.end()).end() if code[m.end()].isspace() else m.end()
        got = k < len(code) and _delimited(code, k + 1, code[k])
        if got and code[k] in _PAIRS:
            j = _QX_BLANKS.match(code, got[1]).end()
            got = j < len(code) and _delimited(code, j + 1, code[j])
        elif got:
            got = _delimited(code, got[1], code[k])
        charge((got[1] if got else len(code)) - m.start())
        if got and re.match(r"[a-zA-Z]*", code[got[1]:got[1] + 32]).group().count("e") >= 2:
            return True
    return False
_QX_BLANKS = re.compile(r"(?:\s|#[^\n]*)*")   # blanks and comments, between Perl's qx and its delimiter


def _quoted_runs(kind, code):
    """(where its text starts, its opening delimiter) of each quoted command in the code: Perl's qx (any delimiter,
    after blanks and comments too, not `qx =>`), Ruby's %x (any but a letter or digit: a blank too; not after a word or
    a quote, where % is the remainder: `"%x" % n`), and each backquote of Perl, Ruby or PHP but `$\\``, a variable
    (which one opens a command can't be told without the whole tokenizer: each is read)."""
    for m in _PERL_QX.finditer(code) if kind == "perl" else ():
        k = _QX_BLANKS.match(code, m.end()).end() if code[m.end():m.end() + 1].isspace() else m.end()
        if k < len(code) and not code.startswith("=>", k):
            yield k + 1, code[k]
    for m in re.finditer(r"(?<![\w'\"`])%x([^A-Za-z0-9\r])", code, re.S) if kind == "ruby" else ():
        yield m.end(), m.group(1)
    for m in re.finditer(r"(?<!\$)`", code) if kind in ("perl", "ruby", "php") else ():
        yield m.end(), "`"


def _call_open(kind, code, k):
    """(where its arguments start, whether in parentheses) of a call whose name ends at `k`, or None where it isn't
    one (_ARG_START)."""
    m = _PAREN.match(code, k) or kind in _ARG_START and _ARG_START[kind].match(code, k)
    return (m.end(), m.group().endswith("(")) if m else None


def _pipe_opened(pieces):
    """The command a 2-argument open's text (Perl's, Ruby's) runs: its pieces without the | in front or behind; None for
    a file (or a mode in front: <, >, +, -); False where a value the code makes there may make it either."""
    out = [p for p in pieces if p != ""] or [""]
    if out[0] is None:
        return False
    out[0] = out[0].lstrip()
    if out[0].startswith("|"):
        return [out[0][1:], *out[1:]]
    if out[0][:1] in ("<", ">", "+", "-"):
        return None
    if out[-1] is None:
        return False
    out[-1] = out[-1].rstrip()
    return [*out[:-1], out[-1][:-1]] if out[-1].endswith("|") else None


# a delete of a folder and all it holds, by language
_DELETES = {"python": re.compile(r"(?<![\w.])(?:shutil\.)?rmtree\s*\(|\bos\.removedirs\s*\("),
            "node": re.compile(r"\b(?:rmSync|rmdirSync|rm|rmdir|rimraf|removeSync|remove|emptyDirSync)\s*\("),
            "perl": re.compile(r"\b(?:rmtree|remove_tree)\b\s*\(?"),
            "ruby": re.compile(r"\bFileUtils\.(?:rm_rf|rm_r|remove_dir|remove_entry(?:_secure)?|rmtree)\b\s*\(?")}
# a write of a file, by language: `call` names it (its target: _written), or `path` is a Path literal's write_text/open
_WRITES = {
    "python": re.compile(r"""(?:pathlib\.)?Path\s*\(\s*(['"])(?P<path>[^'"\\\n]+)\1\s*\)\s*\.(?:write_(?:text|bytes)|(?P<open>open))\s*\(|"""
                         r"(?<![\w.])(?P<call>open|io\.open|codecs\.open|shutil\.(?:copy\w*|move)|"
                         r"os\.(?:open|rename|replace|link|symlink))\s*\("),
    "node": re.compile(r"(?P<path>(?!))?\b(?P<call>writeFile|appendFile|createWriteStream|outputFile|copyFile|rename|"
                       r"cp|link|symlink|Bun\.write|Deno\.(?:writeTextFile|writeFile|create|truncate|open(?:Sync)?))(?:Sync)?\s*\("),
    "perl": re.compile(r"(?P<path>(?!))?\b(?P<call>open|copy|move|rename|symlink|link)\b\s*\(?"),
    "ruby": re.compile(r"(?P<path>(?!))?\b(?P<call>(?:File|IO)\.(?:write|binwrite|open|rename|symlink|link)|"
                       r"FileUtils\.(?:cp|mv|install|copy|move|copy_file|ln|ln_s|ln_sf|touch))\b\s*\(?"),
    "php": re.compile(r"(?P<path>(?!))?\b(?P<call>file_put_contents|fopen|copy|rename|symlink|link|touch)\s*\("),
    "lua": re.compile(r"(?P<path>(?!))?\b(?P<call>io\.open|os\.rename)\s*\(")}
_SECOND = re.compile(r"copy|move|rename|replace|link|symlink|cp|mv|install|ln")   # calls that write their second


_PERL_MODE = re.compile(r"\s*(?:\+[<>]|>>?)")   # Perl's writing modes (`+<` reads and writes)
_MODE_KEYWORD = re.compile(r"""\bmode\s*=\s*(['"])([^'"\n]*)\1""")   # Python's open(…, mode='w')
_WRITE_FLAG_NAME = re.compile(r"\bO_(?:WRONLY|RDWR|CREAT|TRUNC|APPEND|TMPFILE)\b")   # a writing open flag, by name
_INT_FLAG_EXPR = re.compile(r"\s*(?:0[xXoObB][0-9a-fA-F_]+|\d+)(?:\s*[|]\s*(?:0[xXoObB][0-9a-fA-F_]+|\d+))*\s*")


def _arg_slices(kind, text):
    """(start, end) character spans of each top-level argument in `text` (inside a call's argument list)."""
    slices, k = [], 0
    while k < len(text):
        k = _blank_end(text, k, ",)")
        if k >= len(text) or text[k] == ")":
            break
        if text[k] == ",":
            k += 1
            continue
        end = _skip_value(kind, text, k, ",)", lambda _: None)
        slices.append((k, end))
        k = end + (text[end:end + 1] == ",")
    return slices


def _kw_arg(kind, text, name):
    """(_arg_text pieces, raw RHS) of keyword argument `name=...` in `text`, else (None, None)."""
    rx = re.compile(rf"{name}\s*=(?!=)\s*")
    for start, end in _arg_slices(kind, text):
        if m := rx.match(text, start, end):
            return _arg_text(kind, text, m.end(), end, lambda _: None) or None, text[m.end():end].strip()
    return None, None


def _is_write_flags(expr):
    """Whether an open flags expression writes: a writing flag by name (O_WRONLY, O_RDWR, or one that creates,
    truncates or appends), or a number whose access-mode bits write or whose create/truncate/append bits are set."""
    if not expr:
        return False
    if _WRITE_FLAG_NAME.search(expr):
        return True
    if _INT_FLAG_EXPR.fullmatch(expr):
        try:
            val = 0
            for tok in re.split(r"\s*[|]\s*", expr.strip()):
                val |= int(tok, 0)
        except ValueError:   # a number Python doesn't read (08, 0b12, past int's digit limit): read as writing
            return True
        return val & 0o20003103 != 0   # O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND, O_TMPFILE (Linux's numbers)
    return False


_DENO_WRITE_OPT = re.compile(r"\b(?:write|append|create|createNew|truncate)\s*:\s*true\b")   # Deno.open's options


def _written(kind, call, items, text=""):
    """The file a write call writes (its arguments as _call_args gives them; `text`, the call's own source, for a
    keyword mode or flags), or None: an open's only in a writing mode (Python's, Ruby's, PHP's and Lua's mode argument
    with w, a, x, c or +, Python's as `mode=` too, Python's `open` naming its file by `file=` too and `os.open` by
    `path=` and writing only when its flags do, by name or number; Perl's `>`, `>>`, `+<` as its mode, with any layers
    (`>>:utf8`), or in front of its file), a copy's, move's, rename's or link's target, else its first argument."""
    name = call.rsplit(".", 1)[-1]
    if kind == "perl" and name == "open":
        mode = _text_of(items[1]) if len(items) > 1 and isinstance(items[1], tuple) else ""
        m = _PERL_MODE.match(mode)
        rest = mode[m.end():].strip() if m else None
        if rest is None:
            target = None
        elif not rest or rest.startswith(":"):   # open(FH, '>', file), '>>:utf8'
            target = items[2] if len(items) > 2 else None
        else:   # open(FH, ">file")
            target = (rest,)
    elif kind == "python" and call == "os.open":
        # its flags are the second argument, positional or flags=, and its path the first, positional or path=
        slices = _arg_slices(kind, text)
        if items:
            target = items[0]
            flag_text = text[slices[1][0]:slices[1][1]].strip() if len(slices) > 1 else _kw_arg(kind, text, "flags")[1]
        else:
            target, _ = _kw_arg(kind, text, "path")
            _, flag_text = _kw_arg(kind, text, "flags")
        target = target if _is_write_flags(flag_text) else None
    elif kind == "node" and call in ("Deno.open", "Deno.openSync"):
        # Deno.open's options say whether it writes; with none it only reads
        target = items[0] if items and _DENO_WRITE_OPT.search(text) else None
    elif name in ("open", "fopen"):
        mode = _text_of(items[1]) if len(items) > 1 and isinstance(items[1], tuple) else \
            (k.group(2) if (k := _MODE_KEYWORD.search(text)) else None)
        if mode and re.search(r"[waxc+]", mode):
            target = items[0] if items else _kw_arg(kind, text, "file")[0]
        else:
            target = None
    else:
        target = items[1 if _SECOND.match(name) else 0] if len(items) > (1 if _SECOND.match(name) else 0) else None
    return target if isinstance(target, tuple) else None
# git's config keys whose value it runs as a shell command (an alias's only with a leading !), and its value if given
_GIT_RUNS_KEY = (r"alias\.[^=\s]+|core\.(?:editor|pager|sshcommand|fsmonitor|askpass|gitproxy|alternaterefscommand)|"
                 r"sequence\.editor|credential\.(?:[^=\s]*\.)?helper|diff\.(?:external|[^=\s]*\.(?:textconv|command))|"
                 r"(?:diff|merge)tool\.[^=\s]*\.cmd|merge\.[^=\s]*\.driver|filter\.[^=\s]*\.(?:clean|smudge|process)|"
                 r"gpg\.(?:[^=\s]*\.)?program|pager\.[^=\s]*|interactive\.difffilter|sendemail\.[^=\s]*(?:cmd|server)|"
                 r"uploadpack\.packobjectshook|remote\.[^=\s]*\.(?:uploadpack|receivepack)|submodule\.[^=\s]*\.update|"
                 r"web\.browser|(?:browser|man)\.[^=\s]*\.cmd")
_GIT_RUNS = re.compile(rf"(?is)({_GIT_RUNS_KEY})(?:=(.*))?")
# a git config key this parser reads as a git command or a forced push: alias.<name>, remote.<name>.mirror and
# remote.<name>.push; its value if given (KEY=VALUE)
_GIT_CONFIG_KEY = re.compile(r"(?is)(alias)\.([^=\s]+)(?:=(.*))?|remote\..+\.(mirror|push)(?:=(.*))?")
_GIT_ENV_KEY = re.compile(r"GIT_CONFIG_KEY_\d+")   # a -c key the environment gives git (_git_config_env)
_CONFIG_ENV = re.compile(r"(?i)--config-env=(alias|include)")   # git's options that read config it can't see
_INCLUDE = re.compile(r"(?i)include(if)?\.")
# git's own options that take a value (before its subcommand), and its subcommands' options whose value it runs as a
# shell command (grep's -O only attached: alone, the word after it is the pattern)
_GIT_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--attr-source"}
_GIT_CODE_OPTS = {"rebase": ("-x", "--exec"), "difftool": ("-x", "--extcmd"), "grep": ("-O", "--open-files-in-pager"),
                  "filter-branch": ("--setup", "--tree-filter", "--index-filter", "--env-filter", "--msg-filter",
                                    "--commit-filter", "--parent-filter", "--tag-name-filter"),
                  "clone": ("-u", "--upload-pack"), "fetch": ("--upload-pack",), "pull": ("--upload-pack",),
                  "ls-remote": ("--upload-pack",), "archive": ("--exec",), "push": ("--receive-pack", "--exec"),
                  "send-email": ("--sendmail-cmd", "--to-cmd", "--cc-cmd", "--header-cmd", "--smtp-server")}


def parse(command):
    return analyse(command)[0]


_ARITH_CONTEXT = re.compile(r"\$\(\(|\(\(|\blet\b|\$\{[A-Za-z_][A-Za-z0-9_]*\[")
_DECLARE_KW = re.compile(r"\b(?:declare|local|typeset)\b")
_DECLARE_INT = re.compile(r"\s-i\b")
_ARITH_SUB = re.compile(r"\$\((?!\()|`|\$\{[^{}]*\$\}\s*\(")
_ARITH_INDEX = re.compile(r"(?<![\w'\"])[A-Za-z_][A-Za-z0-9_]*\[")


_DIGIT_MASK = str.maketrans("0123456789", "\x01" * 10)
_FOLD_OK = re.compile(r"^[A-Za-z](?:[A-Za-z0-9_-]|[./](?![./0-9]))*$")
_FOLD_TOK = re.compile(r"[A-Za-z][A-Za-z0-9_./-]*[0-9][A-Za-z0-9_./-]*")
_PLAIN_LOOP_RUN = re.compile(r"(?:[A-Za-z0-9_./+-]+(?=[ \t;\n])[ \t]*)+")
_FOLD_RESERVED = frozenset({
    "a\x01\x01y", "a\x01a", "argv\x01", "as-pid-\x01", "atan\x01", "authorized_keys\x01", "aws-sigv\x01", "b\x01sum",
    "base\x01\x01", "bunzip\x01", "bypass-\x01fa", "bz\x01", "bzip\x01", "capture\x01", "capture\x01e", "d\x01",
    "diff\x01", "dns-ipv\x01-addr", "dos\x01unix", "expand-aws-sigv\x01", "expand-dns-ipv\x01-addr",
    "expand-expect\x01\x01\x01-timeout", "expand-hostpubmd\x01", "expand-hostpubsha\x01\x01\x01", "expand-krb\x01",
    "expand-oauth\x01-bearer", "expand-proxy-tls\x01\x01-ciphers", "expand-socks\x01",
    "expand-socks\x01-gssapi-service", "expand-socks\x01-hostname", "expand-socks\x01a", "expand-tls\x01\x01-ciphers",
    "expect\x01\x01\x01-timeout", "expm\x01", "files\x01-from", "fprint\x01", "google-re\x01", "gpg\x01",
    "gpiimme\x01\x01\x01\x01\x01\x01\x01\x01\x01\x01", "hostpubmd\x01", "hostpubsha\x01\x01\x01", "html\x01text",
    "http\x01", "http\x01-only", "http\x01-prior-knowledge", "id_ed\x01\x01\x01\x01\x01", "inet\x01-only", "ip\x01",
    "ipv\x01", "k\x01s", "known_hosts\x01", "krb\x01", "ksh\x01\x01", "l\x01", "latin-\x01", "log\x01", "log\x01\x01",
    "log\x01p", "lz\x01", "md\x01", "md\x01sum", "microk\x01s", "microk\x01s.kubectl", "mkfs.ext\x01", "mp\x01",
    "no-\x01way", "no-bypass-\x01fa", "no-diff\x01", "no-ipv\x01", "no-post\x01\x01\x01", "no-proxy-http\x01",
    "no-sha\x01-name", "no-socks\x01-basic", "no-socks\x01-gssapi", "no-socks\x01-gssapi-nec", "no-use-http\x01",
    "no-utf\x01", "no-zdiff\x01", "o\x01", "oauth\x01-bearer", "open\x01", "p\x01\x01", "pip\x01", "policy\x01",
    "popen\x01", "popen\x01e", "post\x01\x01\x01", "proxy\x01", "proxy-http\x01", "proxy-tls\x01\x01-ciphers",
    "proxy-tlsv\x01", "proxychains\x01", "ps\x01", "python\x01", "r\x01", "re\x01", "round_\x01\x01up", "s\x01",
    "s\x01-setuidgid", "s\x01.amazonaws.com", "sha\x01\x01\x01", "sha\x01\x01\x01sum", "sha\x01-name", "sha\x01sum",
    "socks\x01", "socks\x01-basic", "socks\x01-gssapi", "socks\x01-gssapi-nec", "socks\x01-gssapi-service",
    "socks\x01-hostname", "socks\x01a", "sqlite\x01", "sslv\x01", "t\x01", "tbz\x01", "tls\x01\x01-ciphers",
    "tlsv\x01", "unlz\x01", "use-http\x01", "use-pep\x01\x01\x01", "utf\x01", "utf-\x01", "v\x01", "v\x01-pool-size",
    "woff\x01", "zdiff\x01",
})


def _fold_loop_values(values, mentioned):
    """Collapse safe same-digit-length literal loop values into one representative per skeleton, returning
    (folded_values, weights, has_non_foldable) or None when nothing folds. Each weight is
    (total, distinct_all, gone_distinct, piece_distinct) so fill()/simple()/flush() charge the exact MAX_WORK budget."""
    if len(values) <= 8:
        return None
    skels = "\x00".join(values).translate(_DIGIT_MASK).split("\x00")
    seen_all, seen_head, seen_tail = set(), set(), set()
    order, groups, mixed, saved = [], {}, False, False
    for idx, (v, sk) in enumerate(zip(values, skels)):
        in_head = idx < 4
        b = groups.get(sk)
        if b is not None and v not in mentioned:
            b[1] += 1
            saved = True
            if v not in seen_all:
                b[2] += 1
                seen_all.add(v)
            if in_head:
                if v not in seen_head:
                    b[3] += 1
                    seen_head.add(v)
            elif v not in seen_tail:
                b[4] += 1
                seen_tail.add(v)
            continue
        if sk != v and b is None and v not in mentioned and _FOLD_OK.match(v):
            sk_low = sk.lower()
            segs = sk_low.split("/")
            base = segs[-1]
            ext = base.rsplit(".", 1)[-1] if "." in base else ""
            if not (sk_low in _FOLD_RESERVED or ext in _FOLD_RESERVED or
                    any(seg in _FOLD_RESERVED for seg in segs)):
                is_new = v not in seen_all
                seen_all.add(v)
                gh = 1 if in_head and v not in seen_head else 0
                pt = 1 if not in_head and v not in seen_tail else 0
                if in_head:
                    seen_head.add(v)
                else:
                    seen_tail.add(v)
                groups[sk] = [v, 1, 1 if is_new else 0, gh, pt]
                order.append(("g", sk))
                continue
        mixed = True
        is_new = v not in seen_all
        seen_all.add(v)
        gh = 1 if in_head and v not in seen_head else 0
        pt = 1 if not in_head and v not in seen_tail else 0
        if in_head:
            seen_head.add(v)
        else:
            seen_tail.add(v)
        order.append(("r", (v, 1, 1 if is_new else 0, gh, pt)))
    if not saved:
        return None
    out, weights = [], []
    for kind, item in order:
        if kind == "g":
            rep, tot, dist, gh, pt = groups[item]
            out.append(rep)
            weights.append((tot, dist, gh, pt))
        else:
            v, tot, dist, gh, pt = item
            out.append(v)
            weights.append((tot, dist, gh, pt))
    return out, weights, mixed


class _FoldAbort(Exception):
    """Internal early exit when a folded parse discovers fold_unsafe and will be re-run unfolded."""


def analyse(command, persistent_target=None, readings=True, work=None, downloads=False, aliases=None, globs=frozenset(),
            pieces=True, located=True, fold=False, wrapped=True):
    """(the commands, the normalised lines, the other words that name something, the files redirections write, the
    code, what else it learned: _learned). `readings`: False reads the line only as written, without its second
    readings (_Parser.simple). `work`: a budget ([characters parsed]) several parses share, MAX_WORK in all.
    `downloads`: the line may download (_may_download), so a function on it isn't read (_Parser.define). `aliases`:
    the aliases the line defines ({name: [values]}), read wherever a command has the name (_Parser.emit): bash may
    parse a use after its definition runs (a trap's action, a later line), so the line is read again with them until
    it defines no more; `globs`: the glob options its commands set (_globs_set), read again with them until it sets no
    more. `pieces`: False reads no loop value's own reading (_Parser.pieces). `located`: False reads no program word as
    the program a quoted `"$(which X)"` locates (LOCATED): the line is read again so when it defines a function or runs
    eval, source, `.` or enable (as the parse reads them, whatever the text), since what which, command or type print
    is then its. A line with a NUL is unread: no shell reads one (bash's strings end there; a spawn refuses one), and a
    terminal's typed text holds one where keys put text in it the hook can't read (agent_hooks.UNKNOWN). `wrapped`:
    False leaves a pwsh -Command line to its caller (powershell.analyse reads the payload)."""
    if wrapped and _WRAPPER.match(command):
        from . import powershell
        payload, cause = powershell.wrapper(command)
        if payload is not None:
            parsed = powershell.analyse(payload, persistent_target, readings, work, pieces=pieces)
            causes = parsed[5].get("powershell_unread", ())
            if not causes:
                return parsed
            cause = causes[0]
        # Preserve today's foreign-shell parse decision for unread inline wrappers. A -File script has no readable
        # payload and keeps today's ordinary shell decision without gaining a new unknown-tool hold.
        out = list(analyse(command, persistent_target, readings, work, downloads, aliases, globs, pieces, located,
                           fold, wrapped=False))
        if cause:
            learned = dict(out[5])
            learned["powershell_unread"] = [cause]
            out[5] = learned
        return tuple(out)
    if "\x00" in command:
        raise ParseError("a NUL character")
    ctx = {"cmds": [], "lines": [], "refs": [], "written": [], "kept": [], "kept_batches": [], "always_cut": [],
           "cut": [], "steps": [], "redefined": set(), "functions": {}, "calling": [], "read": [], "assigned": [],
           "unresolved": set(), "uncalled": {}, "exported": set(), "ifs_named": _names_ifs(command),
           "downloads": downloads or bool(_DOWNLOADS.search(command)), "decoded": set(), "command_names_mutable": False,
           "pipes": 0, "depth": 0, "work": [0] if work is None else work, "exp": 0,
           "persistent_target": persistent_target, "any_set": False,
           "brace": min(MAX_BRACE, (64 << 10) - len(command)),   # what brace expansions may still add
           "readings": readings, "nested": set(), "line": command, "placed": [], "programs": [],
           "aliases": {k: list(v) for k, v in (aliases or {}).items()},
           "subscripts": [], "arith": False, "files": {}, "runs": [], "code_files": {}, "alias_used": set(),
           "namerefs": {},
           "arith_names": set(), "unread_values": set(), "code_names": [], "made_files": set(),
           "opaque_values": set(), "joined_values": set(), "reassigned": set(), "export_built": False,
           "stdin_moved": False, "stdin_made": False, "more": False,
           # since an expansion set a variable the parser can't follow, each command is unread (simple); each variable
           # a ${F=w} may have given its word w, and those words (dollar, ways); each value the line gives IFS (None:
           # one it can't read), each literal it gives a variable anywhere, and each command with what its unquoted
           # expansions may expand to and the variables they read whose literals it doesn't know there (_made_text)
           "assigns": False, "defaults": {}, "ifs_values": [], "given": {}, "split_values": [], "exports": set(),
           "globopts": _glob_options(command, globs),
           # each loop value's own reading (_Parser.pieces): its lines and code, what they cost, and whether the budget
           # left them out
           "pieces": pieces, "piece_lines": [], "piece_batches": [], "piece_work": 0, "pieces_cut": False,
           "located": located, "located_read": False,
           "fold": fold, "folded": False, "fold_unsafe": False, "folded_mixed": False, "fold_ratio": 1.0}
    # A literal can become an arithmetic variable name on the same line. Read
    # substitutions inside its array index when that line has an arithmetic
    # evaluation context; bash re-expands that index while evaluating it.
    # (declare, local or typeset with -i after it: -i after the first one, so the line is read once)
    for line in command.replace("\\\n", "").splitlines():   # bash deletes a backslash-newline before it reads
        has_context = any(marker in line for marker in ("$((", "((", "let ", "declare ", "local ", "typeset ", "${"))
        test_open = line.find("[[")
        has_test_context = test_open >= 0 and any(line.find(op, test_open + 2) >= 0 for op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"))
        if has_context and (_ARITH_CONTEXT.search(line) or (d := _DECLARE_KW.search(line)) and _DECLARE_INT.search(line, d.end())) \
                or has_test_context:
            parameterized_index = _has_parameterized_index(line)
            if parameterized_index and _ARITH_SUB.search(line):
                raise ParseError("a parameterized arithmetic subscript on a line with a substitution is not supported")
            literals = list(_STR.finditer(line))
            i = 0
            while i < len(line):
                m = _ARITH_INDEX.search(line, i)
                if not m:
                    break
                start = m.start()
                end = line.find("]", m.end())
                if end < 0:
                    break
                word = line[start:end + 1]
                if "$" in word or "`" in word:
                    literals.append((start, end + 1, word))
                i = end + 1
            for literal in literals:
                text = literal.group(2) if hasattr(literal, "re") else literal[2]
                if _subscript_substitution(text):
                    _substitutions(text, ctx, ["arithmetic subscript"])
    top = _Parser(command, ctx, [], base=0)
    try:
        top.script()
        if _POSIX_MODE.search(command) and _BASH_ONLY.search(command):
            raise ParseError("an operator only bash has, on a line that may turn on POSIX mode, is not supported")
        for *run, known in list(ctx["runs"]):   # a script the line runs, again now that a heredoc on its line is read
            top.known = known   # (what the line knew where it runs)
            top.read_file(*run)
        done = set()   # BASH_ENV's and ENV's files, with every write to them on the line (one their code names too)
        while todo := [key for key in ctx["code_files"] if key not in done]:
            for name, value, via in todo:
                done.add((name, value, via))
                top.known = ctx["code_files"][(name, value, via)]
                top.code_file(name, value, list(via))
        # a function the line defines and doesn't call after (a definition after its name's last call too), or
        # exports, runs where the policy doesn't see it (a later call in a shell that persists, any bash child): its
        # body is read as if it ran, and it is held
        held = [(name, body) for name, bodies in ctx["functions"].items()
                for body in (bodies if name in ctx["exported"] else ctx["uncalled"].get(name, []))]
        # and so is an alias it defines and doesn't use (once the line is read with all of them: below)
        held += [(f"alias {name}", value) for name, values in ctx["aliases"].items() if ctx["aliases"] == (aliases or {})
                 and name not in ctx["alias_used"] for value in values]
        for name, body in held:
            first = len(ctx["cmds"])
            p = top.parser(body, [f"{'' if name.startswith('alias ') else 'function '}{name} (defined)"])
            p.known = {}
            p.script()
            for c in ctx["cmds"][first:first + 1]:
                c["opaque"] = True
        _made_text(ctx)
        _home_readings(ctx)
        _tracekit_copies(ctx)
        # a value the line gives with a substitution in a subscript (x='a[$(cmd)]'), on a line where bash may evaluate
        # one as a name or a number (_Parser.word): bash runs the substitution then
        done = set()
        while ctx["arith"] and (todo := [s for s in ctx["subscripts"] if s not in done]):
            for text, via in todo:
                done.add((text, via))
                _substitutions(text, ctx, [*via, "arithmetic subscript"])
    except _FoldAbort:
        # a function body's dry parser raises it from a copy of ctx, so its marks are set here, where the engine reads
        # them and decides the line again unfolded
        ctx["folded"] = ctx["fold_unsafe"] = True
        return ([], [], [], [], [], _learned(ctx))
    except ParseError as e:
        e.at = top.i   # where the line stops being readable: the words before it may still be (engine._plain)
        e.cmds = ctx["cmds"]   # and the commands it read before (a substitution in a subscript: let 'x[$(cmd)]')
        raise
    again = None
    if ctx["located_read"] and (ctx["functions"] or any(c["argv"][0] in ("eval", "source", ".", "enable")
                                                         for c in ctx["cmds"])):
        again = analyse(command, persistent_target, readings, ctx["work"], downloads, aliases, globs, pieces, False)
    elif ctx["aliases"] != (aliases or {}):
        again = analyse(command, persistent_target, readings, ctx["work"], downloads, ctx["aliases"], globs, pieces,
                        located)
    elif ctx["functions"] and not ctx["downloads"] and _may_download(ctx):
        again = analyse(command, persistent_target, readings, ctx["work"], downloads=True, aliases=aliases, globs=globs,
                        pieces=pieces, located=located)
    elif not (more := _globs_set(ctx["cmds"])) <= ctx["globopts"]:
        again = analyse(command, persistent_target, readings, ctx["work"], downloads, aliases, ctx["globopts"] | more,
                        pieces, located)
    if again is not None:
        again[5]["more"] |= ctx["more"]   # (what this reading read decided how the line is read again)
        return again
    # a download that writes a file the line can't name (download_writes, _unnamed_write) may write any: held
    for c in ctx["cmds"]:
        if c["argv"][0] in ("curl", "wget"):
            writes, unnamed = download_writes(c["argv"])
            if unnamed or any(_unnamed_write(w, ctx) for w in writes):
                c["opaque"], c["unread"] = True, "output"
    ctx["cut"] += ctx["always_cut"]
    active = False
    for step in reversed(ctx["steps"]):
        if not ctx["command_names_mutable"] and (not active or _data_write(step, ctx["cmds"])):
            ctx["cut"] += step["marks"]
            step["cut"] = bool(step["marks"])
        active |= not step["inert"]
    for step, cmd, indexes in ctx.get("cut_data_words", []):
        if step.get("cut"):
            cmd["data_words"] = indexes
    for step, cmd in ctx.get("cut_data_stdin", []):
        if step.get("cut"):
            cmd["data_stdin"] = True
    for words, progs, data_steps, gones in ctx["kept_batches"]:
        blank = {i for indexes, step in data_steps if step.get("cut") for i in indexes}
        words = ["" if i in blank else w for i, w in enumerate(words)]
        ctx["kept"] += _lines(words, progs) + [x for gone in gones for x in _lines_without(
            words, progs, {i: t for i, t in gone.items() if i not in blank})]
    # each loop value's own reading (_Parser.pieces), read after the line as it was, in what its budget leaves: past
    # it, none is, and the line as it was is held (pieces_cut: TK-SHELL-PARSE), never looser than it
    ctx["pieces_cut"] |= ctx["work"][0] + ctx["piece_work"] > MAX_WORK
    if not ctx["pieces_cut"]:
        ctx["work"][0] += ctx["piece_work"]
        ctx["lines"] += ctx["piece_lines"]
        for words, progs, data_steps, gone in ctx["piece_batches"]:
            blank = {i for indexes, step in data_steps if step.get("cut") for i in indexes}
            ctx["kept"] += _lines_without(["" if i in blank else w for i, w in enumerate(words)], progs,
                                          {i: t for i, t in gone.items() if i not in blank})
    if ctx["folded"] and (ctx["files"] or ctx["ifs_values"] or ctx["functions"] or ctx["pieces_cut"]):
        ctx["fold_unsafe"] = True
    code, at = [], 0
    for a, b in sorted(ctx["cut"]):   # each cut a space, so the text on either side doesn't join
        code += [command[at:a], " "]
        at = b
    return (ctx["cmds"], [x for x in ctx["lines"] if x], ctx["refs"], ctx["written"],
            ["".join(code) + command[at:]] + [x for x in ctx["kept"] if x], _learned(ctx))


def _xtrace(argv):
    """Whether set or shopt -o may turn on xtrace (which expands PS4): an x in set's option cluster, -o xtrace, or an
    option the line builds."""
    built = any(re.search(r"[$`]", a) for a in argv[1:])
    if argv[0] == "set":
        return built or any(re.fullmatch(r"[-+][A-Za-z]*x[A-Za-z]*", a) or a == "xtrace" for a in argv[1:])
    return argv[0] == "shopt" and any(re.fullmatch(r"-[a-z]*o[a-z]*", a) for a in argv[1:]) and (
        built or "xtrace" in argv[1:])


def _made_text(ctx):
    """Once the line is read: a variable it gives text it makes and can't read (unread_values: a substitution's output
    that may be crafted, what read reads from such text) or joins parameters it doesn't know (joined_values: `Z=$X$Y`
    of X='a[$', Y='(cmd)]'), where bash evaluates the value as arithmetic or a name (`x=$(printf …); : $((x))`,
    declare -i, ${s:x}: a subscript in it runs) is held; where code bash parses again
    holds it, or a value read, mapped or otherwise not one the parser can name (opaque_values), in any order on the
    line (eval "echo $x"), that command is opaque. A name export or readonly is given from such text (`export $(cat
    .env | xargs)`) doesn't run a subscript (bash's export doesn't evaluate one), but may set PS4, BASH_ENV or a value
    arithmetic reads: held only on a line with a later shell, a script run by its path, xtrace (`set -x`, `shopt -os
    xtrace`, an option the line builds) or arithmetic."""
    if (ctx["unread_values"] | ctx["joined_values"]) & ctx["arith_names"]:
        raise ParseError("a value the line makes, evaluated as arithmetic or a name, is not supported")
    for cmd, names in ctx["code_names"]:
        cmd["opaque"] = cmd["opaque"] or bool(names & (ctx["unread_values"] | ctx["opaque_values"]))
    if ctx["export_built"] and (ctx["arith_names"] or any(
            c["argv"][0] in SHELLS or "/" in c["word"] or _xtrace(c["argv"]) for c in ctx["cmds"])):
        raise ParseError("a name export gives from text the parser can't read, beside a shell, xtrace or arithmetic, "
                         "is not supported")
    # a shopt that changes how bash parses (`#` as text under interactive_comments off, extglob, aliases, POSIX), on a
    # line with code bash reads again: that code is read with bash's usual grammar
    if any(c["via"] for c in ctx["cmds"]) and any(
            c["argv"][0] in ("shopt", "set") and _PARSING_OPTIONS & set(c["argv"][1:]) for c in ctx["cmds"]):
        raise ParseError("a shopt that changes how bash parses, on a line with code bash reads again, is not supported")
    # bash splits an unquoted expansion at IFS's characters (a blank, by default): a command whose unquoted expansion
    # reads a variable the line gives a literal with one only after it (a loop or function may run it first), which
    # it didn't read, is held; and where the line gives IFS a value, one whose values may hold one of its characters
    # or a blank (bash's default may no longer split there), as the parser reads them split at a blank or as one word
    chars = None if None in ctx["ifs_values"] else set(" \t\n" + "".join(ctx["ifs_values"]))
    for cmd, values, names in ctx["split_values"]:
        later = [v for n, k in names for v in ctx["given"].get(n, ())[k:]]
        if any(v and (chars is None or chars & set(v)) for v in later + (values if ctx["ifs_values"] else [])):
            cmd["opaque"], cmd["unread"] = True, cmd.get("unread") or "split"


# a home or root as a word names it: ~ (~user too), $HOME, /home/<u>, /Users/<u>, /root or /
_HOME_OR_ROOT = re.compile(r"(?:~[\w.-]*|\$HOME|\$\{HOME\}|/+(?:home|Users)(?:/+[^/]+)?|/+root)?/*")
# the start of a word that names a Windows drive's root (C:\, c:/; Git Bash's /c/ and /cygdrive/c/, WSL's /mnt/c/),
# with its Users folder (Windows reads names in any case), or the home's variable (%USERPROFILE%, $USERPROFILE,
# PowerShell's $env:USERPROFILE, $Home, $env:HOME and $env:HOMEPATH): _windows_home
_WINDOWS_HOME = re.compile(r"(?i)(?:[a-z]:(?=[/\\])|/(?:cygdrive/|mnt/)?[a-z](?![^/\\])|"
                           r"\$env:(?:homedrive|systemdrive)(?![^/\\])|%(?:homedrive|systemdrive)%(?![^/\\]))"
                           r"(?:([/\\]+users)(?:[/\\]*(?:\$env:username|\$\{env:username\}|%username%)(?![^/\\]))?"
                           r"(?![^/\\]))?|"
                           r"(%userprofile%|\$\{userprofile\}|\$userprofile|\$env:userprofile|\$\{env:userprofile\}|\$home|"
                           r"\$\{home\}|\$env:home(?:path)?|\$\{env:home(?:path)?\})(?![^/\\*?])")


def _windows_home(word):
    """`word` read as / , /Users/… or ~ where it names a Windows root or home (_WINDOWS_HOME) and is a root or home
    so (_HOME_OR_ROOT, before any trailing pattern: C:\\Users\\u\\* is /Users/u/*; a drive's variable, $env:HOMEDRIVE,
    is its root; a user's folder named by %USERNAME% or $env:USERNAME is the home), its \\ as /; else `word`. A
    pattern right after a home's variable is a path's last part, the \\ before it bash took out (%USERPROFILE%*)."""
    m = _WINDOWS_HOME.match(word)
    if not m:
        return word
    rest = word[m.end():].replace("\\", "/")
    if m.group(2):
        read = "~" + ("/" if rest[:1] in ("*", "?") else "") + rest
    elif m.group(1):
        named = re.search(r"(?i)[/\\]*(?:\$env:username|\$\{env:username\}|%username%)$", word[:m.end()])
        read = ("~" if named else "/Users") + rest
    else:
        read = rest or "/" * (m.group()[0] in "$%")
    return read if _HOME_OR_ROOT.fullmatch(read.rstrip("/*?.")) else word


COMPOSE_VALUED = frozenset(("-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory",
                            "--ansi", "--parallel", "--progress"))   # (compose's options before its command that take a value)


def _runs_container(name, args):
    """Whether a docker, podman or compose command runs a container: `run`, `create`, `container run`, and compose's
    `run` after its own options (`docker compose -f c.yml run`, `docker-compose -p x run`)."""
    if name.endswith("-compose") or args[:1] == ["compose"]:
        rest = args if name.endswith("-compose") else args[1:]
        k = 0
        while k < len(rest) and rest[k].startswith("-"):
            k += 2 if rest[k] in COMPOSE_VALUED else 1
        return rest[k:k + 1] in (["run"], ["create"])
    return args[:1] in (["run"], ["create"]) or args[:2] == ["container", "run"]


_CONTAINER_DELETES = frozenset(("rm", "find", "sh", "bash", "dash", "ash", "zsh", "ksh", "busybox"))   # (what a mount's folder is deleted by)


def _mounted(word, mounts):
    """(`word` with a container path of `mounts` (container path to host path) as the host's, whether it had one): a
    word at or under the path, or a script (a word with a blank) that names it as a word of its own."""
    for dst, src in mounts.items():
        if word.rstrip("/") == dst or word.startswith(dst.rstrip("/") + "/"):
            return src.rstrip("/") + word[len(dst):] or "/", True
    points = [re.escape(d) for d in mounts if d != "/"]
    if points and re.search(r"\s", word):
        new, n = re.subn(rf"(?<![\w./~$-])(?:{'|'.join(points)})(?![\w.-])", lambda m: mounts[m.group()], word)
        return new, n > 0
    return word, False


def _function_variable(word):
    """Whether `word` is NAME=VALUE with a NAME bash imports from the environment as a function (BASH_FUNC_x%%, an
    older bash's x())."""
    target, eq, _ = word.partition("=")
    return bool(eq) and (target.startswith("BASH_FUNC_") or "%%" in target or "()" in target)


# GitHub's ref endpoint (gh api's path, or in a URL) and its GraphQL endpoint, and a field or body naming force with
# any value but a literal false or 0 (a JSON "force" key, `-F force=$F`, gh's `-F force=@file`, GraphQL's `force:`)
_GIT_REFS = re.compile(r"(?:^|/)repos/[^/\s]+/[^/\s]+/git/refs(?:/|$|[?#])")
_GRAPHQL = re.compile(r"(?:^|/)graphql/?(?:$|[?#])")
_FORCE_FIELD = re.compile(r'(?i)(?:^-f|(?<![\w$-]))force"?\s*(?::=|[:=])\s*(?!"?(?-i:false|0)"?\s*(?:$|[,}&)]))')
# the options that give an API call's body, per program: from a file or input, a field (only its name is read: a
# value is that field's alone) or data read whole; HTTPie's and xh's (any other program's) items are fields too
_BODY_OPTIONS = {"gh": {"--input": "file", "-f": "field", "-F": "field", "--field": "field", "--raw-field": "field"},
                 "curl": {"-T": "file", "--upload-file": "file", "-d": "data", "--data": "data", "--data-ascii": "data",
                          "--data-binary": "data", "--data-raw": "data", "--data-urlencode": "data", "--json": "data"},
                 "wget": {"--post-file": "file", "--body-file": "file", "--post-data": "data", "--body-data": "data"}}
_CURL_FLAGS = "012346aBfgGhiIjJklLMnNOpqRsSvVZ#:"   # curl's short options with no value (`-sd @f` is -s -d @f)


def _ref_update(name, args):
    """How an API call (gh api, curl, wget, HTTPie, xh) updates a GitHub ref: "force" with a field or body naming force
    (any value but a literal false or 0) to /repos/<owner>/<repo>/git/refs/…, or in a GraphQL updateRef or updateRefs;
    "unread" for a call to a ref with a body the parser can't read (_unread_body), which may force, and for a GraphQL
    call whose query it can't read (from a file or input, `-F query=@m.graphql`, `--input q.json`, or built at run
    time), which may be any write an inline one is held for; else None. A PATCH without force only fast-forwards the
    ref, as a plain push does.
    lean: a body from stdin through a pipe or redirect (`… | http PATCH …`) isn't read; read it if an agent sends one"""
    refs, graphql = any(_GIT_REFS.search(a) for a in args), any(_GRAPHQL.search(a) for a in args)
    if (refs or graphql and any(re.search(r"updateRefs?\b", a) for a in args)) and any(
            _FORCE_FIELD.search(a) for a in args):
        return "force"
    if graphql and (_unread_body(name, args) or name == "gh" and _unread_query(args)):
        return "unread"
    return "unread" if refs and _unread_body(name, args) else None


def _unread_query(args):
    """Whether gh api's GraphQL query is one the parser can't read: a field's value from a file (`-F query=@f`, which
    -F reads), a substitution (`-f query="$(cat f)"`) or a variable the line doesn't give (`-f query="$Q"`; a query's
    own `$f` is GraphQL's variable)."""
    for i, a in enumerate(args):
        if a in ("-f", "-F", "--field", "--raw-field"):
            opt, value = a, args[i + 1] if i + 1 < len(args) else ""
        elif re.match(r"-[fF].", a) or a.startswith(("--field=", "--raw-field=")):
            opt, value = (a.split("=", 1) if a.startswith("--") else (a[:2], a[2:]))
        else:
            continue
        key, _, v = value.partition("=")
        if key == "query" and (re.search(r"\$\(|`", v) or re.fullmatch(r"\$\{?\w+\}?", v) or
                               opt in ("-F", "--field") and v.startswith("@")):
            return True
    return False


# curl's options, long names: those that take a value (an --expand- one too, as its option), the flags (a --no- one
# is its flag), and its short letters as long ones; the options whose value is a file it writes. They are curl 8.7.1's
# own list (`curl --help all`, kept in tests/data and compared with these) and _CURL_NEWER's, each with the release
# that added it. A long option the tables don't hold is one the reader can't place (download_writes)
_CURL_NEWER = {"ech": "8.8.0", "ip-tos": "8.9.0", "vlan-priority": "8.9.0", "keepalive-cnt": "8.9.0", "mptcp": "8.9.0",
               "show-headers": "8.10.0", "skip-existing": "8.10.0", "dump-ca-embed": "8.10.0", "tls-earlydata": "8.11.0",
               "ssl-sessions": "8.12.0", "upload-flags": "8.13.0", "sigalgs": "8.14.0", "out-null": "8.16.0",
               "parallel-max-host": "8.16.0", "follow": "8.16.0", "knownhosts": "8.17.0", "proxy-http3": "8.21.0",
               "httpsig-algo": "8.22.0", "httpsig-headers": "8.22.0", "httpsig-key": "8.22.0",
               "httpsig-keyid": "8.22.0"}
_CURL_VALUED = frozenset((
    "abstract-unix-socket alt-svc aws-sigv4 cacert capath cert cert-type ciphers config connect-timeout connect-to "
    "continue-at cookie cookie-jar create-file-mode crlfile curves data data-ascii data-binary data-raw data-urlencode "
    "delegation dns-interface dns-ipv4-addr dns-ipv6-addr dns-servers doh-url dump-header ech egd-file engine "
    "etag-compare etag-save expect100-timeout form form-string ftp-account ftp-alternative-to-user ftp-method "
    "ftp-port ftp-ssl-ccc-mode happy-eyeballs-timeout-ms haproxy-clientip header help hostpubmd5 hostpubsha256 hsts "
    "httpsig-algo httpsig-headers httpsig-key httpsig-keyid interface ip-tos ipfs-gateway json keepalive-cnt "
    "keepalive-time key key-type knownhosts krb libcurl limit-rate "
    "local-port login-options mail-auth mail-from mail-rcpt max-filesize max-redirs max-time netrc-file noproxy "
    "oauth2-bearer output output-dir parallel-max parallel-max-host pass pinnedpubkey preproxy proto proto-default "
    "proto-redir proxy proxy-cacert proxy-capath proxy-cert proxy-cert-type proxy-ciphers proxy-crlfile "
    "proxy-header proxy-key proxy-key-type proxy-pass proxy-pinnedpubkey proxy-service-name proxy-tls13-ciphers "
    "proxy-tlsauthtype proxy-tlspassword proxy-tlsuser proxy-user proxy1.0 pubkey quote random-file range rate "
    "referer request request-target resolve retry retry-delay retry-max-time sasl-authzid service-name sigalgs "
    "socks4 socks4a socks5 socks5-gssapi-service socks5-hostname speed-limit speed-time ssl-sessions stderr "
    "telnet-option tftp-blksize time-cond tls-max tls13-ciphers tlsauthtype tlspassword tlsuser trace trace-ascii "
    "trace-config unix-socket upload-file upload-flags url url-query user user-agent variable vlan-priority "
    "write-out").split())
_CURL_BARE = frozenset((
    "anyauth append basic ca-native cert-status compressed compressed-ssh create-dirs crlf digest disable "
    "disable-eprt disable-epsv disallow-username-in-url doh-cert-status doh-insecure dump-ca-embed fail fail-early "
    "fail-with-body false-start follow form-escape ftp-create-dirs ftp-pasv ftp-pret ftp-skip-pasv-ip ftp-ssl-ccc "
    "ftp-ssl-control get globoff haproxy-protocol head http0.9 http1.0 http1.1 http2 http2-prior-knowledge http3 "
    "http3-only ignore-content-length include insecure ipv4 ipv6 junk-session-cookies list-only location "
    "location-trusted mail-rcpt-allowfails manual metalink mptcp negotiate netrc netrc-optional next no-alpn "
    "no-buffer no-clobber no-keepalive no-npn no-progress-meter no-sessionid ntlm ntlm-wb out-null parallel "
    "parallel-immediate path-as-is post301 post302 post303 progress-bar proxy-anyauth proxy-basic proxy-ca-native "
    "proxy-digest proxy-http2 proxy-http3 proxy-insecure proxy-negotiate proxy-ntlm proxy-ssl-allow-beast "
    "proxy-ssl-auto-client-cert proxy-tlsv1 proxytunnel raw remote-header-name remote-name remote-name-all "
    "remote-time remove-on-error retry-all-errors retry-connrefused sasl-ir show-error show-headers silent "
    "skip-existing socks5-basic socks5-gssapi socks5-gssapi-nec ssl ssl-allow-beast ssl-auto-client-cert "
    "ssl-no-revoke ssl-reqd ssl-revoke-best-effort sslv2 sslv3 styled-output suppress-connect-headers tcp-fastopen "
    "tcp-nodelay tftp-no-options tls-earlydata tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 tr-encoding trace-ids trace-time use-ascii "
    "verbose version xattr").split())
_CURL_SHORT = {
    "0": "http1.0", "1": "tlsv1", "2": "sslv2", "3": "sslv3", "4": "ipv4", "6": "ipv6", ":": "next", "#": "progress-bar",
    "a": "append", "A": "user-agent", "B": "use-ascii", "b": "cookie", "c": "cookie-jar", "C": "continue-at",
    "d": "data", "D": "dump-header", "e": "referer", "E": "cert", "f": "fail", "F": "form", "g": "globoff",
    "G": "get", "h": "help", "H": "header", "i": "include", "I": "head", "j": "junk-session-cookies",
    "J": "remote-header-name", "k": "insecure", "K": "config", "l": "list-only", "L": "location", "m": "max-time",
    "M": "manual", "n": "netrc", "N": "no-buffer", "o": "output", "O": "remote-name", "p": "proxytunnel",
    "P": "ftp-port", "q": "disable", "Q": "quote", "r": "range", "R": "remote-time", "s": "silent", "S": "show-error",
    "t": "telnet-option", "T": "upload-file", "u": "user", "U": "proxy-user", "v": "verbose", "V": "version",
    "w": "write-out", "x": "proxy", "X": "request", "y": "speed-time", "Y": "speed-limit", "z": "time-cond",
    "Z": "parallel"}
_CURL_WRITES = {"dump-header", "cookie-jar", "etag-save", "libcurl", "trace", "trace-ascii", "stderr",
                "hsts", "alt-svc", "ssl-sessions"}
# wget's, checked against GNU Wget 1.25.0's own `--help` (tests/data/wget-1.25.0-help.txt, compared with these by
# test_the_download_option_table_is_wgets_own), read as getopt_long
# reads them: a long option by any unique prefix, with its value after `=` or as the next word; the short letters as
# long ones (-nd, -nH, -nc, -np, -nv are -n with a letter); the options whose value is a file it writes, and those
# that make it write files the reader can't name (a URL list or metalink file, a wgetrc command or file, a name the
# server picks, a recursive fetch, host and path folders)
_WGET_VALUED = frozenset((
    "output-file append-output execute config input-file base bind-address bind-dns-address dns-servers tries "
    "retry-on-http-error output-document backups quota limit-rate wait waitretry timeout dns-timeout "
    "connect-timeout read-timeout user password use-askpass local-encoding remote-encoding directory-prefix "
    "cut-dirs default-page http-user http-password header compression max-redirect proxy-user proxy-password "
    "referer save-cookies load-cookies post-data post-file method body-data body-file secure-protocol certificate "
    "certificate-type private-key private-key-type ca-certificate ca-directory crl-file pinnedpubkey random-file "
    "egd-file ciphers hsts-file ftp-user ftp-password level accept reject accept-regex reject-regex regex-type "
    "domains exclude-domains include-directories exclude-directories user-agent restrict-file-names "
    "prefer-family progress report-speed rejected-log warc-file warc-header warc-max-size warc-dedup "
    "warc-tempdir follow-tags ignore-tags start-pos input-metalink metalink-index preferred-location").split())
_WGET_BARE = frozenset((
    "version help background debug quiet verbose no-verbose server-response spider continue timestamping "
    "no-clobber show-progress inet4-only inet6-only no-check-certificate check-certificate ignore-case "
    "keep-session-cookies no-cookies ignore-length no-cache no-proxy no-dns-cache no-glob no-netrc no-iri iri "
    "unlink https-only no-hsts hsts auth-no-challenge content-on-error retry-connrefused retry-on-host-error "
    "no-http-keep-alive save-headers trust-server-names content-disposition adjust-extension convert-links "
    "convert-file-only backup-converted mirror page-requisites strict-comments follow-ftp span-hosts relative "
    "no-parent no-directories force-directories no-host-directories protocol-directories recursive xattr "
    "no-config retr-symlinks preserve-permissions no-remove-listing passive-ftp no-passive-ftp ftps-implicit "
    "ftps-resume-ssl ftps-clear-data-connection ftps-fallback-to-ftp delete-after force-html "
    "metalink-over-http no-warc-compression no-warc-digests no-warc-keep-log warc-cdx ask-password "
    "no-if-modified-since no-use-server-timestamps random-wait keep-badhash").split())
_WGET_SHORT = {
    "o": "output-file", "a": "append-output", "e": "execute", "i": "input-file", "B": "base", "t": "tries",
    "O": "output-document", "Q": "quota", "w": "wait", "T": "timeout", "P": "directory-prefix", "l": "level",
    "A": "accept", "R": "reject", "D": "domains", "I": "include-directories", "X": "exclude-directories",
    "U": "user-agent", "V": "version", "h": "help", "b": "background", "d": "debug", "q": "quiet", "v": "verbose",
    "S": "server-response", "N": "timestamping", "c": "continue", "x": "force-directories", "r": "recursive",
    "m": "mirror", "p": "page-requisites", "k": "convert-links", "K": "backup-converted", "E": "adjust-extension",
    "H": "span-hosts", "L": "relative", "F": "force-html", "4": "inet4-only", "6": "inet6-only"}
_WGET_N = {"d": "no-directories", "H": "no-host-directories", "c": "no-clobber", "p": "no-parent", "v": "no-verbose"}
_WGET_WRITES = {"output-document", "output-file", "append-output", "save-cookies", "hsts-file", "rejected-log",
                "warc-file"}
_WGET_UNNAMED = {"execute", "config", "input-file", "input-metalink", "trust-server-names", "content-disposition",
                 "recursive", "mirror", "page-requisites", "force-directories", "protocol-directories", "level", "base"}


def _url_basename(url, query=False):
    """The name a URL's path ends in (wget's with its query, which it keeps in the name). One urllib can't split (a
    bracket that is no IPv6 host: curl's glob `http://10.0.0.[1-2]/.env`) is read from its raw path, after the scheme
    and the host's first `/`; None when it has no path there, whose name the line can't tell. Any host with a bracket is
    read so (an IPv6 one to the same name), since urlsplit refuses a bracket that is no IPv6 host only from Python
    3.9.21 and 3.11.4 on."""
    try:
        parts = urllib.parse.urlsplit(url if "://" in url else "//" + url)
        if re.search(r"[][]", parts.netloc):
            raise ValueError("a bracket in the host")
    except ValueError:
        rest = re.sub(r"^[A-Za-z][\w+.-]*://", "", url)
        if "/" not in rest:
            return None
        path, _, q = rest.partition("/")[2].partition("#")[0].partition("?")
        parts = urllib.parse.SplitResult("", "", path, q, "")
    return posixpath.basename(parts.path) + ("?" + parts.query if query and parts.query else "")


def download_writes(argv):
    """(the files a curl or wget command writes, as its words name them; whether it may write a file the reader can't
    name), read on an allow-list of each program's options: one the table doesn't hold is unplaceable, and so is a
    config file (-K, --config, wget's -e), a list of URLs, a name the server picks (-J, --content-disposition), a
    recursive fetch or host folders. curl writes each -o, each URL's name with -O or --remote-name-all (in
    --output-dir), and the headers, cookies, trace, error output and caches its options name; wget its -O, or else each
    URL's name (in -P), and its log, cookies and caches. Stdout (`-`) and /dev/null are no file."""
    curl, args = argv[0] == "curl", argv[1:]
    valued, flags, short = (_CURL_VALUED, _CURL_BARE, _CURL_SHORT) if curl else (_WGET_VALUED, _WGET_BARE, _WGET_SHORT)
    given, urls, unread, i = [], [], False, 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            urls += args[i:]
            break
        if a.startswith("--"):
            name, eq, value = a[2:].partition("=")
            if curl:
                name, eq, value = a[2:], "", ""   # (curl takes no `=`: the whole word names the option)
                base = name[7:] if name.startswith("expand-") else name[3:] if name.startswith("no-") else name
                if name not in valued and name not in flags and base in valued | flags:
                    name = base if base in flags else name if name in valued else base
            elif name not in valued and name not in flags:   # getopt_long: a unique prefix
                hits = [o for o in valued | flags if o.startswith(name)]
                name = hits[0] if len(hits) == 1 else name
            if name in valued:
                if not eq:
                    value, i = (args[i], i + 1) if i < len(args) else ("", i)
                given.append((name, value))
            elif name in flags and not eq:
                given.append((name, None))
            else:
                unread = True
        elif a.startswith("-") and len(a) > 1:
            if not curl and a[1] == "n" and len(a) == 3 and a[2] in _WGET_N:
                given.append((_WGET_N[a[2]], None))
                continue
            for j in range(1, len(a)):
                name = short.get(a[j])
                if name is None:
                    unread = True
                    break
                if name in valued:
                    value = a[j + 1:]
                    if not value:
                        value, i = (args[i], i + 1) if i < len(args) else ("", i)
                    given.append((name, value))
                    break
                given.append((name, None))
        else:
            urls.append(a)
    names = {n for n, _ in given}
    writes = [v for n, v in given if n in (_CURL_WRITES if curl else _WGET_WRITES)]
    urls += [v for n, v in given if n == "url"]
    if curl:
        folder = next((v for n, v in reversed(given) if n == "output-dir"), "")
        named = [v for n, v in given if n == "output"]
        if names & {"remote-name", "remote-name-all"}:
            named += [_url_basename(u) for u in urls]
        writes += [posixpath.join(folder, w) if folder and w not in ("-", "/dev/null") else w
                   for w in named if w is not None]
        unread |= None in named or bool(names & {"config", "remote-header-name"})
    else:
        folder = next((v for n, v in reversed(given) if n == "directory-prefix"), "")
        if "output-document" not in names and "spider" not in names:
            bases = [_url_basename(u, True) for u in urls]
            writes += [posixpath.join(folder, n) if folder else n for n in bases if n is not None]
            unread |= None in bases
        unread |= bool(names & _WGET_UNNAMED)
    return [w for w in writes if w not in ("-", "/dev/null", "")], unread


def _unnamed_write(path, ctx):
    """Whether a file a download writes is named in a way the line can't tell: a substitution, a pattern, curl's #1
    (a glob's part) or {{name}} (its variable), or a variable the line gives no value."""
    return bool(re.search(r"\$\(|`|[*?[]|#\d|\{\{", path)) or any(
        n not in ctx["given"] for n in re.findall(r"\$\{?([A-Za-z_]\w*|\d)", path))


def _unread_body(name, args):
    """Whether an API call's body is one the parser can't read: from a file or input (gh's --input, curl's -T or
    `-d @f`, wget's --body-file) or built by an expansion (curl's or wget's data, `-d "$B"`; a gh, HTTPie or xh field's
    name, `-F "$K=true"`)."""
    options = _BODY_OPTIONS.get(name, {"--raw": "data"})
    for i, a in enumerate(args):
        opt, value = a, args[i + 1] if i + 1 < len(args) else ""
        if a.startswith("--"):
            opt, eq, attached = a.partition("=")
            value = attached if eq else value
        elif a.startswith("-") and len(a) > 2:   # a short option's value attached (-d@f), after curl's flags (-sd)
            a = "-" + (a[1:].lstrip(_CURL_FLAGS) if name == "curl" else a[1:])
            opt, value = a[:2], a[2:] or value
        elif name not in _BODY_OPTIONS and "=" in a:   # an HTTPie or xh item: a field (a header's name has a colon)
            opt, value = "field", a.partition("=")[0].removesuffix(":")
            if ":" in value:
                continue
        how = "field" if opt == "field" else options.get(opt)
        if how == "file" or how == "data" and (value.startswith("@") or re.search(r"[$`]", value)) or \
                how == "field" and re.search(r"[$`]", value.partition("=")[0]):
            return True
    return False


def target_directories(args, taking="Smog"):
    """(the directories cp's, ln's, install's or mv's -t options give, the other arguments): GNU's --target-directory
    (abbreviated as getopt takes it, `--target=D`), and -t in any cluster (`-rt D`, `-tD`) unless a letter before it
    is one of `taking`, which takes a value (`-St`, `-mt`); a value is the rest of its word, else the next word."""
    dirs, rest, i = [], [], 0
    while i < len(args):
        a, i = args[i], i + 1
        if a == "--":
            rest += ["--"] + args[i:]
            break
        long = a.startswith("--t") and "--target-directory".startswith(a.partition("=")[0])
        short = None if long else re.match(r"-[^-%s]*t(.*)" % taking, a, re.S)
        if not (long or short):
            rest.append(a)
            continue
        value = a.partition("=")[2] if long and "=" in a else short.group(1) if short else ""
        if not value and i < len(args):
            value, i = args[i], i + 1
        dirs += [value] if value else []
    return dirs, rest


def _copy_operands(args):
    """cp's, ln's, install's or mv's possible sources and destinations. Each option is read both ways, with a value
    (GNU's `--sparse X` or `--suf X`, after the operands too) and without (BSD's `install -S`), so a word after one may
    be either; none with -t (target_directories, not the value of a letter before it that takes one in GNU's or BSD's
    tools: `-Stk`), whose copies keep their sources' names."""
    if target_directories(args, "SmogBfDhlMNT")[0]:
        return [], []
    ops, value = [], False   # (each operand, whether it may be an option's value)
    for i, a in enumerate(args):
        if a == "--":
            ops += [(w, False) for w in args[i + 1:]]
            break
        if a.startswith("-") and a != "-":
            value = "=" not in a
            continue
        ops.append((a, value))
        value = False
    if len(ops) < 2:
        return [], []
    last = max(k for k, (_, v) in enumerate(ops) if not v or k == 0)   # the destination, if each value is one
    return [w for w, _ in ops[:-1]], [w for w, _ in ops[last:]]


def _base(path):
    """The name a path's last part gives: //tmp/tk, ./tk, sub/tk/ and .\\tk (Windows reads \\ as /) are all tk."""
    return posixpath.basename(posixpath.normpath(path.replace("\\", "/")))


def _tracekit_copies(ctx):
    """A path a cp, ln, install or mv on the line makes of Tracekit's entry point (the console script, the package or
    its __main__.py or cli.py) or of a source the parser can't name (an expansion, a substitution or a pattern: it may
    be Tracekit's, `$(command -v tracekit)`, /usr/local/bin/trace?it), run by any path with that name (a copy's
    folder is not followed: //tmp/tk, a relative tk run as /abs/tk, sub/tk after a cd), or by python as a script or a
    module (`python -m tk` of tk.py), is read as the tracekit command too (TK-D012), wherever on the line.
    lean: a copy an earlier call made is read by its own name; TK-D012's comment and docs/limits.md say so"""
    made = set()
    for c in ctx["cmds"]:
        if c["argv"][0] in ("cp", "ln", "install", "mv"):
            sources, dests = _copy_operands(c["argv"][1:])
            if any(_TRACEKIT_SCRIPT.fullmatch(s) or re.search(r"[$`*?[]", s) for s in sources):
                made |= {_base(d) for d in dests}
    if not made:
        return
    for c in list(ctx["cmds"]):
        run = ["tracekit", *c["argv"][1:]] if c.get("word") and _base(c["word"]) in made else \
            _python_runs(c["argv"][1:], made) if _kind(c["argv"][0]) == "python" else None
        if run is not None:
            ctx["cmds"].append(dict(c, argv=run, via=c["via"] + [c["argv"][0]]))


def _home_readings(ctx):
    """Each recursive rm the line runs, read again where its operands name a home or root another way: a relative one
    after a cd or pushd there (`cd && rm -rf *`), one through a link the line made there (`ln -s ~ h; rm -rf h/*`) and
    the words echo or printf pipes into xargs (`echo ~ | xargs rm -rf`) or a here-string gives it (_xargs_here_words),
    and a Windows root or home (_windows_home: C:\\ is /, %USERPROFILE% is ~; in a find's or rsync's words too), so
    TK-D004 reads them as that home or root, and TK-D014 as a system folder.
    Every other command xargs runs (also through env, sudo …) is read again with the words echo or printf pipes into
    it too (`echo URL | xargs curl -d x`), so a rule reads the words it gets.
    Also `setcap -` read with the capabilities on its stdin in place of its `-` (`echo cap_setuid+ep | setcap - ./x`),
    so TK-A077 reads them as setcap's own words: what the stage before it prints when the line gives that exactly
    (echo, printf's %s and %b, a herestring or heredoc cat copies), else its own herestring or heredoc; piped input
    the line doesn't give exactly, a pipe and a herestring or heredoc both, or a heredoc or herestring whose text holds
    a variable or a substitution the parser didn't resolve, reads as every capability.
    lean: in the line's order, whatever subshell or branch the cd is in; a cd elsewhere (or one it can't name) ends it"""
    where, links, printed, fed, listed = None, {}, {}, None, {}
    queue = list(ctx["cmds"])   # (and each command xargs -I runs for an input word, read as the others are)
    for c in queue:
        argv = c["argv"][:1] + [_windows_home(a) for a in c["argv"][1:]]
        if argv[0] in ("find", "rsync") and argv != c["argv"]:
            ctx["cmds"].append({**c, "argv": argv, "via": c["via"] + ["read at home"]})
        ops = [a for a in argv[1:] if not a.startswith("-")]
        if argv[0] in ("cd", "pushd"):
            where = "~" if not ops else ops[0] if ops[0] and _HOME_OR_ROOT.fullmatch(ops[0]) else None
        elif argv[0] == "ln" and len(ops) > 1 and _HOME_OR_ROOT.fullmatch(ops[0]) and any(
                re.fullmatch(r"-\w*s\w*|--symbolic", a) for a in argv[1:]):
            links[ops[-1].rstrip("/")] = ops[0]
        elif argv[0] in ("echo", "printf") and ops:
            for p, s in dict.fromkeys([(c["pipeline"], c.get("stage", 0)), *(c.get("reaches") or ())]):
                printed.setdefault(p, []).append((s, ops))
        elif argv[0] in _PS_LISTS:   # what a recursive Remove-Item right after it in the pipeline deletes
            if not _narrows(argv[1:]):
                # (every reading of the stage: a variable's second reading must not replace the first)
                listed.setdefault((c["pipeline"], c.get("stage", 0)), []).extend(_removes("ri", ["-r", *argv[1:]]) or [])
        elif argv[0] in _PS_REMOVES and (paths := listed.get((c["pipeline"], c.get("stage", 0) - 1))) and \
                _removes(argv[0], [*argv[1:], "\0"]) == ["\0"]:
            ctx["cmds"].append({**c, "argv": ["rm", "-r", *paths], "via": c["via"] + ["read with its input"]})
        elif argv[0] in ("xargs", "gxargs"):
            fed = c
        given, filled = False, []   # (the words echo or printf pipes in, to what xargs runs: through env, sudo … too)
        if ("xargs" in c["via"] or "gxargs" in c["via"]) and not c.get("filled"):
            spots = [(c["pipeline"], c.get("stage", 0)), *(c.get("reaches") or ())]
            extra = [w for p, s in spots for ps, ws in printed.get(p, ()) if ps < s for w in ws]
            if extra and c.get("replace"):
                filled += extra
            elif extra:
                argv, given = argv + extra, True
        if c["via"][-1:] in (["xargs"], ["gxargs"]):
            words = [] if c.get("filled") else _xargs_here_words(fed, c)
            if c.get("replace"):
                filled += words
            else:
                argv = argv + words
        words, put = list(dict.fromkeys(filled)), c.get("replace")
        # xargs -I puts each input word in place of its string, in every word: the first sixteen each in a command of
        # its own, the rest in one that has them all (a word with the string once for each)
        runs = [[a.replace(put, w) for a in c["argv"]] for w in words[:MAX_FILLED]]
        if len(words) > MAX_FILLED:
            runs.append([x for a in c["argv"] for x in ([a.replace(put, w) for w in words[MAX_FILLED:]] if put in a else [a])])
        for run in runs:
            run = {**c, "argv": run, "replace": None, "filled": True, "via": c["via"] + ["read with its input"]}
            ctx["cmds"].append(run)
            queue.append(run)
        if argv[0] == "setcap" and "-" in argv:
            # what the stage before it prints (Parser.said; a heredoc cat copies is in that cat's stdin), else its own
            # herestring or heredoc; None, input the line doesn't give exactly, is read as every capability (all+ep)
            # (one inside a group, subshell, function or shell that is itself a piped stage reads that pipe: None too),
            # and so is a heredoc or herestring with a $ or backtick left in its text: an expansion the parser didn't
            # resolve (a variable it doesn't know, a substitution, a heredoc's body as written), as a variable echo
            # prints is
            feed = c.get("setcap_in", None if any(s > 0 for _, s in c.get("reaches") or ()) else c["stdin"])
            texts = [t if isinstance(t, str) else " ".join(x for d in t["cmds"] for x in d["stdin"]) for t in feed or ()]
            given = ["all+ep"] if feed is None or any(re.search(r"[$`]", t) for t in texts) else \
                [w for t in texts for w in t.split()]
            if given:
                i = argv.index("-")
                ctx["cmds"].append({**c, "argv": argv[:i] + given + argv[i + 1:], "via": c["via"] + ["setcap's stdin"]})
        if argv[0] != "rm" or not any(re.fullmatch(r"-\w*[rR]\w*|--recursive", a) for a in argv[1:]):
            if given:
                ctx["cmds"].append({**c, "argv": argv, "via": c["via"] + ["read with its input"]})
            continue
        read = [argv[0]]
        for a in argv[1:]:
            if echoed := _echoed(a):   # `$(echo ~)`: the words echo prints, as bash splits them
                read += echoed
                continue
            head, slash, rest = a.partition("/")
            if not a.startswith("-") and head in links and slash:
                a = links[head].rstrip("/") + "/" + rest
            elif a and not a.startswith(("-", "/", "~", "$")) and where is not None:   # (rm '' removes nothing)
                a = where.rstrip("/") + "/" + a
            read.append(a)
        if read != c["argv"]:
            ctx["cmds"].append({**c, "argv": read, "via": c["via"] + ["read at home"]})


# a substitution that only echoes words the line gives (`$(echo ~)`, `` `echo $HOME` ``, `$(echo "$HOME")`: bash
# expands $HOME in double quotes), or printf's a format of no `%` or `\` prints as it is (`$(printf ~)`), or with a
# `%s` format (`$(printf '%s' ~)`), by the program's path or after command or builtin
_ECHO_WORD = r"""(?:[^\s()`'"\\;&|<>]+|"\$(?:HOME|\{HOME\})[^\s()`'"\\;&|<>$]*")"""
_SUBSTITUTED = re.compile(r"\$\(\s*([^()]*?)\s*\)|`\s*([^`]*?)\s*`")
_PRINTS = re.compile(rf"(?:(?:command|builtin)\s+)?(?:(?:/usr)?/bin/)?(?:(?P<echo>echo)|printf(?:\s+(?P<fmt>(?P<q>['\"]?)"
                     rf"%s(?P<nl>\\n)?(?P=q)))?)\s+(?P<words>{_ECHO_WORD}(?:[ \t]+{_ECHO_WORD})*)")


def _echoed(word):
    """The words a substitution `word` that only echoes or prints them gives (_SUBSTITUTED, _PRINTS), as bash splits
    them; else None. printf prints its format alone (one word, no % or \\), or each word of its %s format's arguments
    (one, or each on a line with a \\n)."""
    m = _SUBSTITUTED.fullmatch(word)
    p = m and _PRINTS.fullmatch(m.group(1) if m.group(1) is not None else m.group(2))
    if not p:
        return None
    words = p["words"].replace('"', "").split()
    if p["echo"] or p["fmt"] and (p["nl"] or len(words) == 1):
        return words
    return words if not p["fmt"] and len(words) == 1 and "%" not in words[0] else None


def _xargs_here_words(xargs, c):
    """The words of a here-string or heredoc that `xargs` (its own command, which the parser lists just before) gives
    c, the command it runs (`xargs rm -rf <<< /etc`): split at blanks, as xargs reads its input unless an option says
    otherwise (-0, -d, -a, -E, -e, -J or their long forms: then none; with -I or -i they follow the command's own
    words, as the line it runs for each holds them), and only those that are a path from /
    in letters, digits and `_./:-` (the parser doesn't expand or unquote what xargs reads); from ~ too in a here-string
    written without quotes, and from $HOME or ${HOME} where bash expands it, unquoted or in double quotes (`<<< ~`,
    `<<< "$HOME"`; `<<< '~'` and `<<< '$HOME'` are those names), or that a substitution there only echoes
    (`<<< $(echo ~)`, _echoed)."""
    n = len(c["argv"])   # (the program by its base name in c, as written in xargs's words)
    if xargs is None or len(xargs["argv"]) <= n or xargs["argv"][len(xargs["argv"]) - n + 1:] != c["argv"][1:]:
        return []
    for a in xargs["argv"][1:len(xargs["argv"]) - n]:
        name = a.split("=")[0]
        if len(name) > 2 and any(o.startswith(name) for o in ("--null", "--delimiter", "--arg-file", "--eof")) \
                or re.match(r"-[^-LlnPs0adEeJ]*[0adEeJ]", a):   # (L, l, n, P and s take the rest as a value)
            return []
    return [w for s in c.get("stdin", ()) for w in _echoed(str(s).strip()) or ()] + [
        w for s in c.get("stdin", ()) for w in s.split()
        if re.fullmatch(r"/[A-Za-z0-9_./:-]*", w) or getattr(s, "at", None) and (
            getattr(s, "inner", None) == s.at and re.fullmatch(r"~[A-Za-z0-9_./:-]*", w) or
            not getattr(s, "lit", True) and re.fullmatch(r"\$(?:HOME|\{HOME\})[A-Za-z0-9_./:-]*", w))]


def hidden_commands(cmds, refs):
    """The texts an argument may run as a shell command, for the engine to read (Engine.decide): each word of a command
    with a blank in it, outside its data words (data_words; a search's words, _searches; echo's, printf's and a jq
    filter's text), the words of a program whose code the parser reads itself (a shell's, an interpreter's, eval's,
    git's) and a word holding a substitution (which it read), and each assignment's value; each also from after each
    of its first four `=` that ends a name or option (`--eval=…`, `exec=…`, `ProxyCommand=…`), without a leading `!`
    or `|` (vim's -c '!…', LESSOPEN's '|…'); the engine reads each also without its first word (gdb's 'shell …',
    expect's 'spawn …', osascript's 'do shell script …'). A text with no letter but in the escapes of a blank a
    database statement reads as one (`\\n`, `\\t`, `\\r`) names no program a rule names, unless a `$'…'` spells one
    (`$'\\162\\155'` is rm), so it isn't read (`x '1 2'`, `psql -c "\\n \\n"`).
    lean: a command in one word with no blank (`man -P reboot`) isn't read; read it if one turns up"""
    words = []
    for c in cmds:
        argv = c["argv"]
        if argv[0] in SHELLS or argv[0] in _DATA_COMMANDS or argv[0] in _READS_ITS_CODE or argv[0] in DASH_C or \
                _kind(argv[0]) or _searches(argv) or c["via"][-1:] == ["read at home"]:
            continue
        data = data_words(argv) | set(c.get("data_words", ()))
        words += [w for i, w in enumerate(argv) if i and i not in data]
    words += [r for r in refs if _ASSIGN.match(r)]
    out = []
    for w in dict.fromkeys(w for w in words if _BLANK.search(w) and not _SUBSTITUTION.search(w)):
        texts, at = [w], 0
        while len(texts) < 5 and (m := _NAMED.match(w, at)):
            at = m.end()
            texts.append(w[at:])
        for t in texts:
            out.append(t.lstrip(" \t\n!|"))
    return [t for t in dict.fromkeys(out) if _BLANK.search(t.strip()) and (
        _LETTER.search(_ESCAPED_BLANK.sub(" ", t)) or "$'" in t)]


_BLANK = re.compile(r"[ \t\n]")
_LETTER, _ESCAPED_BLANK = re.compile(r"[^\W\d_]"), re.compile(r"\\[ntr]")
# the `=` of a name or option before a value, from the word's start or the last such `=` (`--a=exec=cmd`): four
_NAMED = re.compile(r"[^\s=]*=")
# programs whose words the parser reads as code itself (emit): their arguments are read exactly
_READS_ITS_CODE = {"eval", "watch", "parallel", "sg", "nix-shell", "git", "ssh", "trap", "alias", "compgen"}
# commands whose words are text they print or a pattern they match (TK-D012's and the like's data, never a command)
_DATA_COMMANDS = {"echo", "printf", "jq", "yq", "gojq", "jaq"}


def _searches(argv):
    """Whether a command only searches: grep, rg, ag, ack and their kin (rg without --pre, which runs a command on each
    file), or git grep, whose words are patterns and files (its -O, which runs a pager, is read as code)."""
    if argv[0] == "git":
        sub = _git_sub(argv[1:])
        return sub is not None and argv[1 + sub] == "grep"
    return argv[0] in _SEARCHERS and not any(a == "--pre" or a.startswith("--pre=") for a in argv[1:])


_SEARCHERS = frozenset(("grep", "egrep", "fgrep", "zgrep", "rg", "ag", "ack", "pgrep"))


def charge(work, n):
    """Spend `n` of a parse's budget (analyse's `work`), which everything else its decision reads shares (the engine's
    reading of it, its other readings, the arguments it reads as commands): _Spent past MAX_WORK."""
    work[0] += n
    if work[0] > MAX_WORK:
        raise _Spent("the decision's work budget is spent")


def _learned(ctx):
    """What else the parse found: the files redirections read; the assignments that stand alone, (name, the word as
    written), which set a variable of the shell (not of a command's environment); the variables an expansion read
    without a value the line gives it ("*": an indirect ${!x}, which may be any); whether a command may have set any
    variable (or exported one: set, read, declare …), and the names an export of literal names exported; whether a
    second reading (`readings`) read anything the line as written doesn't (more: without it,
    analyse(readings=False) is the same parse); the names of the functions it defines; each name the line gives a
    value (an assignment, a loop's variable), with the literals it may get; whether its loop values' own readings were
    read (pieces) or the budget left them out (pieces_cut); the redirection targets it appends to (`>>`); the glob
    options it sets (globs: _glob_options); `placed`,
    each text it read again as code: (how, at, inner, within), `how` "shell" (a line a shell runs: sh -c's script,
    eval's words, a heredoc a shell reads) or "interp" (an interpreter's program), `at` and `inner` its _At (None, None
    when the line doesn't hold it where the parser can name: a git alias's value, a script the line writes), `within`
    the span of the code it was read from (None: the line); `programs`, each command's (cmd, where its program's word
    is, within): None when the word isn't the program's text as written there (an expansion's, an alias's)."""
    learned = {"read": ctx["read"], "assigned": ctx["assigned"], "unresolved": ctx["unresolved"],
               "any_set": ctx["any_set"], "exports": ctx["exports"], "more": ctx["more"],
               "functions": list(ctx["functions"]), "given": {k: list(v) for k, v in ctx["given"].items()},
               "pieces": bool(ctx.get("piece_lines")) and not ctx.get("pieces_cut"), "pieces_cut": ctx.get("pieces_cut", False),
               "appended": list(ctx.get("appended", ())), "globs": ctx["globopts"], "placed": ctx["placed"],
               "programs": ctx["programs"], "folded": ctx.get("folded", False),
               "fold_unsafe": ctx.get("fold_unsafe", False), "fold_ratio": ctx.get("fold_ratio", 1.0)}
    if ctx.get("powershell_unread"):
        learned["powershell_unread"] = list(dict.fromkeys(ctx["powershell_unread"]))
    return learned


def analyse_argv(argv, readings=True, work=None, downloads=False):
    """analyse() for a command given as an argv list, run without a shell."""
    ctx = {"cmds": [], "lines": [], "refs": [], "written": [], "kept": [], "kept_batches": [], "always_cut": [],
           "cut": [], "steps": [], "redefined": set(), "functions": {}, "calling": [], "read": [], "assigned": [],
           "unresolved": set(), "uncalled": {}, "exported": set(), "ifs_named": False,
           "downloads": downloads or any(_DOWNLOADS.search(a) for a in argv), "decoded": set(),
           "command_names_mutable": False,
           "pipes": 1, "depth": 0, "work": [0] if work is None else work, "exp": 0, "any_set": False, "brace": MAX_BRACE,
           "readings": readings, "nested": set(), "line": None, "placed": [], "programs": [], "aliases": {},
           "subscripts": [], "arith": False, "files": {},
           "runs": [], "code_files": {}, "alias_used": set(), "namerefs": {}, "arith_names": set(), "unread_values": set(),
           "code_names": [], "made_files": set(), "opaque_values": set(), "joined_values": set(), "reassigned": set(), "export_built": False,
           "stdin_moved": False, "stdin_made": False, "more": False, "assigns": False, "defaults": {}, "ifs_values": [], "given": {},
           "split_values": [],
           "exports": set(), "globopts": ()}
    words = [_placed(w, (k, k + 1), (k, k + 1)) for k, w in enumerate(argv)]   # each placed by its index
    lines = _lines(words, _programs(words, _Parser("", ctx, []).emit(list(words), 1, [], [False] * len(words))))
    _made_text(ctx)
    if ctx["functions"] and not ctx["downloads"] and _may_download(ctx):
        again = analyse_argv(argv, readings, ctx["work"], downloads=True)
        again[5]["more"] |= ctx["more"]
        return again
    return (ctx["cmds"], [x for x in lines + ctx["lines"] if x], ctx["refs"], ctx["written"],
            [x for x in lines + ctx["kept"] if x], _learned(ctx))


def _may_download(ctx):
    """Whether a parsed line may download (so its functions aren't read: TK-D002 reads its text, where a body comes
    before the download): a command on it is curl or wget, or has the name of a word the line didn't write plainly
    (quotes, an escape or an expansion made it: c''url, $'\\x63url', $X''rl), which may hide one."""
    return any(c["argv"][0] in ("curl", "wget") or c["argv"][0] in ctx["decoded"] for c in ctx["cmds"])


def _git_sub(args):
    """The index in git's `args` of its subcommand, past its own options and their values; None without one."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in _GIT_VALUE_OPTS else 1
    return i if i < len(args) else None


def _git_env_alias(word):
    """The command a `GIT_CONFIG_VALUE_<n>=…` word may give git through the environment (its key may be one git runs:
    an alias's after its !, core.pager's), else None; ParseError for GIT_CONFIG_PARAMETERS, which this parser doesn't
    read."""
    if word.startswith("GIT_CONFIG_PARAMETERS="):
        raise ParseError("git config from GIT_CONFIG_PARAMETERS is not read")
    m = re.fullmatch(r"(?s)GIT_CONFIG_VALUE_\d+=\s*!?(.*)", word)
    return m and m.group(1)


def _sed_prints(script):
    """Whether a sed script only picks and prints lines: with its /pattern/ addresses left out, nothing but line
    numbers, ranges, braces and the commands that read, write and run nothing."""
    return bool(re.fullmatch(r"[\s\d,$~!;{}+pPlqQnNdDhHgGxz=]*", re.sub(r"/(?:[^/\\\n]|\\.)*/[IM]{0,2}", "", script)))


# files whose text is data: notes, logs and data formats, and anything in a memory, notes or reports folder
_DATA_FILE = re.compile(r"\.(?:md|markdown|txt|text|log|json|jsonl|ndjson|csv|tsv)$|(?:^|/)(?:memory|notes|reports?)/",
                        re.I)
# programs that only read and print what they're given: none runs, copies or writes it, without an option that does
# (rg's --pre, yq's in-place edit, any of less's: + commands, a log file); text filters that read only their input and
# print it (sort and uniq may write a file); commands that read no file. The only company data keeps on a line that
# reads it as data (a download's bytes, text written into a notes file)
PURE_READERS = re.compile(r"cat|head|tail|less|wc|grep|rg|jq|yq|sha(?:1|224|256|384|512)?sum|md5sum|file|stat|ls|diff|"
                          r"cmp")
_READER_RUNS = {"rg": re.compile(r"--pre\b.*"), "yq": re.compile(r"-[A-Za-z]*[is][A-Za-z]*|--in-?place|--split-exp.*"),
                "less": re.compile(r"[-+].*")}
_TEXT_FILTERS = {"cut", "tr", "nl", "fold", "fmt", "column", "tac", "rev", "paste", "comm", "expand", "unexpand"}
NO_FILES = {"cd", "mkdir", "echo", "printf", "true", "false", ":", "sleep", "pwd", "test", "[", "[[", "date"}


def reads_only(c, filters=False, interp=False):
    """Whether a command only reads and prints (PURE_READERS; with `filters`, _TEXT_FILTERS too; with `interp`,
    an interpreter with an inline program that reads data without evaluating it) or reads no file (NO_FILES),
    writing nowhere but /dev/null or stderr."""
    name = c["argv"][0]
    if (PURE_READERS.fullmatch(name) and not (name in _READER_RUNS and any(
            _READER_RUNS[name].fullmatch(a) for a in c["argv"][1:])) or name in NO_FILES or filters and
            name in _TEXT_FILTERS):
        return all(o in ("/dev/null", "/dev/stderr") for o in c.get("out", ()))
    if interp and _is_data_interpreter(c):
        return all(o in ("/dev/null", "/dev/stderr") for o in c.get("out", ()))
    return False


# what else may run on a line whose text written into a data file stays data: commands that only read and print, or
# read no file (reads_only), sort and uniq, ones that write text (echo, printf, cat, tee: steps of their own), remove
# or touch files, sed (one the parser reads: its e runs what it names, else it is unread), and gh's and git's (gh
# posts a file's text, git commits it; their aliases, extensions and git's mv are read below). Nothing that runs code:
# a shell, an interpreter, a project script, make, an agent
_DATA_COMPANY = {"echo", "printf", "cat", "tee", "sort", "uniq", "rm", "touch", "gh", "git", "sed", "gsed"}
# gh's own commands (cobra's names and aliases: any other word runs an alias or an extension, a program of its own)
GH_COMMANDS = frozenset((
    "accessibility", "a11y", "agent-task", "alias", "api", "attestation", "auth", "browse", "cache", "codespace", "cs",
    "completion", "config", "extension", "ext", "extensions", "gist", "gpg-key", "help", "issue", "label", "org", "pr",
    "preview", "project", "release", "repo", "ruleset", "rs", "run", "search", "secret", "ssh-key", "status",
    "variable", "version", "workflow"))
# what gh and git may do with the data file itself: post it (gh's own commands), commit or stage it (not git mv)
_GIT_DATA = {"add", "commit", "merge", "tag", "diff", "status", "log"}


def _data_write(step, cmds):
    """Whether a step that only copies text into files (cat, tee, echo or printf: `data`) writes data a line can't run
    whatever runs after it, on an allow-list: every file it writes is a data file (_DATA_FILE), the text goes on down
    no pipe, every other command on the line is one that runs no code (_DATA_COMPANY, reads_only), and each that names
    one of those files (a word the line builds, or a pattern, may name it) only reads and prints it to the terminal or
    down a pipe of readers and text filters, writes text into it (tee), posts it (gh) or commits it (git add or
    commit). Anything else keeps main's reading: a copy, move or link (cp, mv, ln, install, rsync, dd, git mv), its
    text redirected or appended anywhere (`cat notes/a.md >> ~/.bashrc`), and a command that runs it or may."""
    to = step.get("to")
    if not to or step.get("piped_on") or not all(_DATA_FILE.search(t) and not t.startswith("/dev/") for t in to):
        return False
    names = {n for t in to for n in (posixpath.basename(t), base_name(t))}
    mention = re.compile(r"(?<![\w.-])(?:%s)(?![\w-])" % "|".join(map(re.escape, names)))
    after = {}   # each pipeline's last stage that doesn't only read and print
    for c in cmds:
        if c is not step.get("writer") and not reads_only(c, True):
            after[c["pipeline"]] = max(after.get(c["pipeline"], -1), (c.get("stage") or 0))
    for c in cmds:
        name, args = c["argv"][0], c["argv"][1:]
        if c is step.get("writer"):
            continue
        if not reads_only(c, True) and name not in _DATA_COMPANY or c["opaque"] or \
                names & {posixpath.basename(c["word"]), base_name(c["word"])} or re.search(r"[$`*?[]", c["word"]) or \
                name == "gh" and (args[0] if args else "") not in GH_COMMANDS:
            return False
        if not any(mention.search(w) or re.search(r"[$`*?[]", w) for w in args + list(c.get("in", ())) + list(
                c.get("stdin", ()))):
            continue
        if name == "tee" and all(_DATA_FILE.search(a) for a in args if not a.startswith("-")) and not c["via"] or \
                name == "gh" or name in NO_FILES and reads_only(c) and not c["via"]:
            continue
        if name == "git" and (k := _git_sub(args)) is not None and args[k] in _GIT_DATA and not c.get("out") and \
                not c["via"]:
            continue
        # sed naming it only in its script's text (a link in another note), not as a file it edits or reads, nor
        # after r, R, w or W (a file its script reads or writes)
        script = _sed_options([a for a in args if a], False)[0] if name in ("sed", "gsed") else None   # (BSD's -i '')
        if script is not None and not c["via"] and all(w in script for w in args if mention.search(w)) and \
                not re.search(r"[rRwW][ \t]*[^\s;]*?(?:%s)" % "|".join(map(re.escape, names)), script):
            continue
        if not reads_only(c, True) or c["via"] or after.get(c["pipeline"], -1) > (c.get("stage") or 0):
            return False
    return True


def data_words(argv):
    """Indexes of argv words that are data, not something the command acts on: a git commit or tag message, a log's
    --grep, the pattern a grep-family or Select-String command searches for, a `sed -n` script that only picks and
    prints lines, and the title, body or notes of a GitHub issue, pull request or release."""
    name, i = argv[0], 1
    if name == "select-string":
        return {j for j, a in enumerate(argv[1:], 1) if a.casefold().startswith("-pattern=")}
    if name == "get-content":
        return {j + 1 for j, a in enumerate(argv[1:], 1)
                if a.casefold() in ("-tail", "-totalcount") and j + 1 < len(argv)}
    if name == "gh" and argv[1:2] in (["issue"], ["pr"], ["release"]):
        out = set()
        for j, a in enumerate(argv[2:], 2):
            if a in ("-t", "--title", "-b", "--body", "-n", "--notes", "--subject") and j + 1 < len(argv):
                out.add(j + 1)
            elif a.startswith(("--title=", "--body=", "--notes=", "--subject=")):
                out.add(j)
        return out
    if name == "git":   # the subcommand, after git's own options
        while i < len(argv) and argv[i].startswith("-"):
            i += 2 if argv[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix",
                                  "--config-env") else 1
        name, i = (argv[i] if i < len(argv) else ""), i + 1
        out = set()
        for j, a in enumerate(argv[i:] if name in ("log", "rev-list", "shortlog", "whatchanged", "show", "reflog")
                              else (), i):
            if a == "--grep" and j + 1 < len(argv):
                out.add(j + 1)
            elif a.startswith("--grep="):
                out.add(j)
        if name in ("commit", "tag", "merge", "stash", "notes"):
            for j, a in enumerate(argv[i:], i):
                if a in ("-m", "--message") or re.fullmatch(r"-[A-Za-z]*m", a):
                    out.add(j + 1)
                elif a.startswith("--message=") or (re.match(r"-[A-Za-z]*m.", a) and not a.startswith("--")):
                    out.add(j)
            return out
        if name not in ("grep", "egrep", "fgrep", "rg", "ag", "ack"):
            return out
    if name == "sed" and "-n" in argv[1:]:
        # a script only once it is the script (after -e or -f the words are files) and only while it just picks and
        # prints lines: s, w, r, e and the like write, read or run what they name
        out, i, given = set(), 1, False
        while i < len(argv):
            a = argv[i]
            if a in ("-e", "--expression", "-f", "--file"):
                if a in ("-e", "--expression") and i + 1 < len(argv) and _sed_prints(argv[i + 1]):
                    out.add(i + 1)
                given = True
                i += 2
                continue
            if a.startswith(("--expression=", "--file=")) or (a[:2] in ("-e", "-f") and len(a) > 2):
                if a.startswith(("--expression=", "-e")) and _sed_prints(a.split("=", 1)[1] if a[1] == "-" else a[2:]):
                    out.add(i)
                given = True
            elif a.startswith("-"):
                pass
            elif a:
                if not given and _sed_prints(a):
                    out.add(i)
                break
            i += 1
        return out
    if name not in ("grep", "egrep", "fgrep", "rg", "ag", "ack"):
        return set()
    args = argv[i:]
    if any(a.startswith(("--regexp", "--file", "--pre")) or re.fullmatch(r"-[A-Za-z]*[ef][A-Za-z0-9]*", a)
           for a in args):
        return set()
    for j, a in enumerate(args, i):
        if a == "--":
            return {j + 1}
        if not a.startswith("-"):
            return {j}
    return set()


def _redefined(redefined, name):
    """Whether name may have been redefined."""
    return name in redefined


def _git_stdin_message(argv):
    if not argv or argv[0] != "git":
        return False
    i = 1
    while i < len(argv) and argv[i].startswith("-"):
        i += 2 if argv[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix",
                              "--config-env") else 1
    if i >= len(argv) or argv[i] != "commit":
        return False
    args = argv[i + 1:]
    return any((args[j] == "-F" and j + 1 < len(args) and args[j + 1] == "-") or args[j] == "--file=-"
               for j in range(len(args)))


# a word that is only the path of a program its name names, as bash finds it on PATH, quoted as a whole word:
# `"$(which NAME)"`, `"$(command -v NAME)"`, `"$(type -p NAME)"` (or -P). Unquoted, one that prints nothing (a name
# not found; type -p of a builtin or function) vanishes and the next word runs, so only the quoted word, which runs
# nothing when empty, is read as NAME (the engine also reads the text, quotes gone, in backquotes too, as the script
# a JavaScript runtime runs: only more held)
LOCATED = re.compile(r'"\$\([ \t]*(?:which|command[ \t]+-v|type[ \t]+-[pP])[ \t]+([A-Za-z0-9_.+-]+)[ \t]*\)"')
LOCATED_TEXT = re.compile(r'(?:\$\(|`)[ \t]*(?:which|command[ \t]+-v|type[ \t]+-[pP])[ \t]+([A-Za-z0-9_.+-]+)[ \t]*[)`]')


def _name_unreadable(text):
    """A command name an expansion builds: anything other than a literal name, or a path under a leading $VAR/."""
    return ("$" in text or "`" in text) and bool(_DYNAMIC_CHARACTER.search(_VARIABLE_DIRECTORY.sub("", text)))


_DYNAMIC_CHARACTER = re.compile(r"[$`]")
_VARIABLE_DIRECTORY = re.compile(r"^(\$[A-Za-z_][A-Za-z0-9_]*|\$\{[A-Za-z_][A-Za-z0-9_]*\})/")


# characters the brace expansions of a line may add to it, and no more than keeps it within 64 KiB (the engine's
# MAX_SUBJECT, past which a subject denies as TK-OVERSIZE): past it a word is kept as written, its command unreadable
MAX_BRACE = 16 * 1024
# a sequence bash 3.2 and bash 5 read alike: two plain integers of at most 18 digits, or two letters
_SEQ = re.compile(r"(-?[0-9]{1,18})\.\.(-?[0-9]{1,18})|([A-Za-z])\.\.([A-Za-z])")


def _skip(w, i):
    """The index after the quoted or expanded part of the word w that starts at i (a \\ pair, '...', "...", $'...',
    $"...", ${...}), or i when none starts there. A word with a command or process substitution never gets here."""
    c = w[i]
    if c == "\\":
        return i + 2
    if c == "'":
        j = w.find("'", i + 1)
        return len(w) if j < 0 else j + 1
    if c == '"' or w.startswith(("$'", '$"'), i):
        q, j = (w[i + 1], i + 2) if c == "$" else ('"', i + 1)
        while j < len(w) and w[j] != q:
            j += 2 if w[j] == "\\" else 1
        return j + 1
    if w.startswith("${", i):   # to its matching }, past the quotes in it
        depth, j = 1, i + 2
        while j < len(w) and depth:
            if w[j] == "\\":
                j += 2
                continue
            if w[j] in "'\"":
                j = _skip(w, j)
                continue
            depth += {"{": 1, "}": -1}.get(w[j], 0)
            j += 1
        return j
    return i


def _gobble(w, i):
    """bash's brace_gobbler (braces.c) for the `}` that ends a brace opened just before index i: (its index, the commas
    at the brace's own depth, whether `..` is there), or None. A `}` at that depth ends it only after a comma or `..`
    there, so bash runs `{zq},~/}` as `zq} ~/`; one deeper ends a deeper brace."""
    level, commas, dots = 0, [], False
    while i < len(w):
        j = _skip(w, i)
        if j != i:
            i = j
            continue
        c = w[i]
        if c == "}" and not level and (commas or dots):
            return i, commas, dots
        if c == "{":
            level += 1
        elif c == "}" and level:
            level -= 1
        elif c == "," and not level:
            commas.append(i)
        elif c == "." and not level and w.startswith("..", i) and w[i + 2:i + 3] != "}":
            dots = True
        i += 1
    return None


def _brace_at(w, charge, room=MAX_BRACE):
    """The first brace expression bash expands in the text w (braces.c brace_expand): (its start, the index after its
    `}`, the texts it puts there, whether bash expands those again: a comma's alternatives), or None. It starts at the
    first unquoted `{` (not `${`, and not one that begins w with a `}` after it) that _gobble ends. Unreadable
    (ParseError): one with `..` at its own depth, no comma there and no plain sequence (_SEQ; bash 4 and later expand
    those in ways bash 3.2 doesn't: a step, padding, a sign, both letter cases, braces or commas inside), or a
    sequence of more than `room` words."""
    charge(len(w))
    opens, marks, closes, i = [], [], [], 0   # unquoted: each { that may start one; commas and ..; each }
    while i < len(w):
        j = _skip(w, i)
        if j != i:
            i = j
            continue
        if w[i] == "{" and (i or w[1:2] != "}"):
            opens.append(i)
        elif w[i] == "}":
            closes.append(i)
        elif w[i] == "," or w.startswith("..", i):
            marks.append(i)
        i += 1
    # a `{` opens a brace only with a comma or .. after it and a } after that: past the last such, none does
    last = max((m for m in marks if closes and m < closes[-1]), default=-1)
    for i in opens:
        if i >= last:
            break
        found = _gobble(w, i + 1)
        charge((found[0] if found else len(w)) - i)   # each `{` that ends no brace is read to the end again
        if not found:
            continue
        end, commas, dots = found
        if commas:
            cuts = [i] + commas + [end]
            return i, end + 1, [w[a + 1:b] for a, b in zip(cuts, cuts[1:])], True
        m = _SEQ.fullmatch(w, i + 1, end)
        if not m:
            raise ParseError("a brace expression with .. that isn't a plain sequence is not supported")
        if m.group(3) and m.group(3).isupper() != m.group(4).isupper() or \
                m.group(1) and any(re.match(r"-?0[0-9]", x) for x in m.group(1, 2)):
            raise ParseError("a zero-padded or mixed-case brace sequence is not supported")
        lo, hi = (int(m.group(1)), int(m.group(2))) if m.group(1) else (ord(m.group(3)), ord(m.group(4)))
        if abs(hi - lo) >= room:
            raise ParseError("a brace expansion that makes too much text")
        seq = range(lo, hi + 1) if lo <= hi else range(lo, hi - 1, -1)
        return i, end + 1, [str(x) if m.group(1) else chr(x) for x in seq], False
    return None


def _brace(word, charge, room=MAX_BRACE, depth=0):
    """bash's brace expansion of one word as written, its quotes and escapes kept for the reader: the words it makes,
    in bash's order, or None when it has no brace expression. As bash, each comma's alternative is expanded on its own
    and so is the text after the brace. Unreadable (ParseError) past `room` characters, past the parse budget (the
    strings it builds count), braces nested past MAX_DEPTH, or a command or process substitution in a word whose
    braces expand: each copy would run it, and the parser reads it once."""
    words, rest, found = [""], word, _brace_at(word, charge, room)
    if found is None:
        return None
    if re.search(r"\$\(|`|[<>]\(", word):
        raise ParseError("a substitution in a word with a brace expansion is not supported")
    if depth > MAX_DEPTH:
        raise ParseError("braces nested too deeply")
    while found is not None:
        a, b, texts, again = found
        alts = [x for t in texts for x in ((_brace(t, charge, room, depth + 1) or [t]) if again else [t])]
        made = len(alts) * sum(map(len, words)) + len(words) * sum(len(rest[:a]) + len(x) for x in alts)
        if made > room:
            raise ParseError("a brace expansion that makes too much text")
        charge(made)
        words, rest = [w + rest[:a] + x for w in words for x in alts], rest[b:]
        found = _brace_at(rest, charge, room)
    if sum(map(len, words)) + len(words) * len(rest) > room:
        raise ParseError("a brace expansion that makes too much text")
    return [w + rest for w in words]


# the names the shipped rules protect that a pattern may stand for (`~/.bashr?`, `authorized_key?`, `.git/hook?/x`,
# `id_*`; app.env for any secrets file named *.env: `./*env`)
GLOB_NAMES = (".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshenv", ".zshrc", ".zprofile",
              ".zlogin", ".zlogout", "profile", "bash.bashrc", "zshrc", "zshenv", ".env", "app.env", "id_rsa",
              "id_ed25519", "id_ecdsa", "id_dsa", "authorized_keys", "authorized_keys2", "credentials", "config", "rc",
              ".netrc", ".git-credentials", ".pgpass", ".ssh", ".aws", ".git", "hooks", ".claude", ".codex", ".gemini",
              ".hermes", "docker.sock")
_PATTERN_SYNTAX = re.compile(r"[*?]|\[[^]]*\]")


def _bare(part):
    """`part` without its pattern syntax (_PATTERN_SYNTAX), in linear time: every bracket expression ends by its last
    `]`, so the regex reads only up to there (from each unclosed `[` to the end is quadratic: 40,000 took minutes)."""
    cut = part.rfind("]") + 1
    return _PATTERN_SYNTAX.sub("", part[:cut]) + re.sub(r"[*?]", "", part[cut:])


# a bracket expression's POSIX classes, as bash reads them
_POSIX_CLASSES = {"alpha": str.isalpha, "digit": str.isdigit, "alnum": str.isalnum, "upper": str.isupper,
                  "lower": str.islower, "space": str.isspace, "blank": lambda c: c in " \t",
                  "word": lambda c: c.isalnum() or c == "_", "xdigit": lambda c: c in "0123456789abcdefABCDEF",
                  "punct": lambda c: c.isprintable() and not c.isalnum() and not c.isspace(),
                  "graph": lambda c: c.isprintable() and not c.isspace(), "print": str.isprintable,
                  "cntrl": lambda c: not c.isprintable()}
# the collating symbols bash's [.name.] reads (its collsyms.h: POSIX's names of the portable characters)
_COLLATING = dict(zip(
    "space exclamation-mark quotation-mark number-sign dollar-sign percent-sign ampersand apostrophe left-parenthesis "
    "right-parenthesis asterisk plus-sign comma hyphen hyphen-minus period full-stop slash solidus zero one two three "
    "four five six seven eight nine colon semicolon less-than-sign equals-sign greater-than-sign question-mark "
    "commercial-at left-square-bracket backslash reverse-solidus right-square-bracket circumflex circumflex-accent "
    "underscore low-line grave-accent left-brace left-curly-bracket vertical-line right-brace right-curly-bracket "
    "tilde".split(), " !\"#$%&'()*+,--..//0123456789:;<=>?@[\\\\]^^__`{{|}}~")) | {"tab": "\t", "newline": "\n"}
_STAR, _ANY = object(), object()


def _glob_tokens(part):
    """One component of a pathname pattern as bash matches it: _STAR for a run of `*` (one, so matching stays
    linear), _ANY for `?`, a character, or a bracket expression as (characters, ranges, POSIX classes, negated): `!`
    or `^` negates it; `[=x=]` is x (one character: `[=ab=]` is no equivalence class, so its `[` is one of the set's
    characters and its `]` ends the set), `[.x.]` x or the character a collating symbol names (`[.underscore.]` is
    `_`; an unknown one none); a backslash escapes the next. One without its `]` is a `[`. Linear: where a set read
    from each place would end is found once for all (`shut`), so an unclosed `[` isn't read to the end for each."""
    n = len(part)
    if "[" not in part:
        return _plain_tokens(part)
    # after[c][k]: the first place from k where `c]` starts (c is `:` or `.`), n where none
    after = {}
    for c in ":.":
        at, nxt = n, [n] * (n + 2)
        for k in range(n - 2, -1, -1):
            if part[k] == c and part[k + 1] == "]":
                at = k
            nxt[k] = at
        after[c] = nxt

    def step(j):   # (what the set's member at j is: a kind and its value, where the next one starts); None: no end
        c, nxt = part[j], part[j + 1:j + 2]
        if c == "\\" and nxt:
            return ("char", nxt), j + 2
        if c == "[" and nxt == ":" and (end := after[":"][j + 2]) < n:   # (a name longer than any is none: unread)
            return ("class", part[j + 2:end] if end - j < 12 else ""), end + 2
        if c == "[" and nxt == "=" and part[j + 3:j + 5] == "=]" and j + 2 < n:
            return ("char", part[j + 2]), j + 5
        if c == "[" and nxt == ".":
            end = after["."][j + 2]
            if end == n:
                return None   # bash reads the symbol to the pattern's end: the set has none
            name = part[j + 2:end] if end - j < 32 else ""
            return ("char", name if len(name) == 1 else _COLLATING.get(name, "")), end + 2
        if nxt == "-" and part[j + 2:j + 3] not in ("", "]"):
            return ("range", (c, part[j + 2])), j + 3
        return ("char", c), j + 1

    shut = [None] * (n + 6)   # shut[j]: where a set read from j (past its first member) ends, None if it doesn't
    for j in range(n - 1, -1, -1):
        if part[j] == "]":
            shut[j] = j
        elif (s := step(j)) is not None:
            shut[j] = shut[s[1]]
    out, i = [], 0
    while i < n:
        c = part[i]
        if c == "[":
            neg = part[i + 1:i + 2] in ("!", "^")
            start = i + 1 + neg
            first = step(start) if start < n else None
            end = first and (shut[first[1]] if part[start] == "]" else shut[start])
            if end is not None:
                chars, ranges, classes, j = set(), [], [], start
                while j == start or j < end:
                    (kind, value), j = step(j)
                    if kind == "class":
                        classes.append(_POSIX_CLASSES.get(value, lambda c: False))
                    elif kind == "range":
                        ranges.append(value)
                    else:
                        chars.update(value)
                out.append((frozenset(chars), tuple(ranges), tuple(classes), neg))
                i = end + 1
                continue
        if c != "*" or not out or out[-1] is not _STAR:
            out.append(_STAR if c == "*" else _ANY if c == "?" else c)
        i += 1
    return out


_STARS_AND_ANY = re.compile(r"(\*+|\?)")


def _plain_tokens(part):
    out = []
    for run in _STARS_AND_ANY.split(part):
        if run[:1] == "*":
            out.append(_STAR)
        elif run == "?":
            out.append(_ANY)
        else:
            out.extend(run)
    return out


def _glob_fits(tokens, name, nocase=False):
    """Whether `name` matches a component's tokens (_glob_tokens): one pass over the name, keeping each token it may
    stand at, so time grows with the name times the tokens (_unglob tries only names as long as its fixed tokens)."""

    if not nocase and tuple not in map(type, tokens):   # (no bracket set: two cursors, one star to go back to)
        at, pos, star, mark = 0, 0, -1, 0
        while pos < len(name):
            if at < len(tokens) and tokens[at] is _STAR:
                star, mark, at = at, pos, at + 1
            elif at < len(tokens) and (tokens[at] is _ANY or tokens[at] == name[pos]):
                at, pos = at + 1, pos + 1
            elif star >= 0:
                at, mark = star + 1, mark + 1
                pos = mark
            else:
                return False
        while at < len(tokens) and tokens[at] is _STAR:
            at += 1
        return at == len(tokens)

    def one(t, c):
        if t is _ANY:
            return True
        if isinstance(t, str):
            return t == c or nocase and t.casefold() == c.casefold()
        chars, ranges, classes, neg = t
        hit = c in chars or any(lo <= c <= hi for lo, hi in ranges) or any(f(c) for f in classes) or nocase and (
            c.casefold() in {x.casefold() for x in chars} or any(lo <= c.swapcase() <= hi for lo, hi in ranges))
        return hit != neg

    def close(states):   # a star may stand for nothing
        out = set(states)
        for k in sorted(states):
            while k < len(tokens) and tokens[k] is _STAR:
                k += 1
                out.add(k)
        return out
    states = close({0})
    for c in name:
        states = close({k if tokens[k] is _STAR else k + 1 for k in states if k < len(tokens) and
                        (tokens[k] is _STAR or one(tokens[k], c))})
        if not states:
            return False
    return len(tokens) in states


# a line's shell options that change what a pattern matches: shopt -s dotglob, nocaseglob or extglob, and a GLOBIGNORE
# it sets (which turns dotglob on)
# commands that list or change a file's metadata, not its text: a pattern's names among their words are only its
# bracket sets' (`ls ~/.ssh/id_*` reads no key)
_METADATA = {"ls", "stat", "du", "chmod", "chown", "chgrp"}
_SHOPT = re.compile(r"\bshopt\b([^;&|\n]*)")
_EXTGLOB = re.compile(r"[?*+@!]\(")
_GLOB_OPTIONS = {"dotglob", "nocaseglob", "extglob"}
# zsh's setopt, unsetopt and emulate, and a zsh started with options (-o x, --globdots, its letters: -4 is GLOB_DOTS),
# in at most 16 words after the shell's name, so each search stays linear: a line that may set any, which writes a
# pattern of zsh's syntax, is unreadable (_glob_options; _globs_set reads them and bash -O, as the parse finds them)
_ZSH_OPTIONS = re.compile(r"\b(?:un)?setopt\b|\bemulate\b|(?<![^\s;&|(`/])zsh\s+(?:[^\s;&|]+[ \t]+){0,16}?(?:[-+]o|--\w|"
                          r"[-+]\w*[^cilsxvefdnu\s])")
_BASHOPTS = re.compile(r"\bBASHOPTS\b(?:\+?=([\w:]*)(?=[\s;&|)]|$))?")
# the text one of _SHOPT and _BASHOPTS, or GLOBIGNORE, needs (a quote or `\` dropped)
_GLOB_WORDS = ("shopt", "BASHOPTS", "GLOBIGNORE")
_UNQUOTED = str.maketrans("", "", "'\"\\")   # a text without its quotes and backslashes


def _glob_options(command, more=frozenset()):
    """The shell options `command` sets that change what its patterns match (dotglob, nocaseglob, extglob), read
    anywhere on it, as written and with its quotes and escapes gone (`shopt -s dot''glob` is dotglob): shopt -s and
    BASHOPTS by name, a GLOBIGNORE in any form (set, it turns dotglob on); with `more`, the ones its commands set
    (_globs_set: shopt -s, bash -O, zsh's). One set in a way the parser can't read (a name in a variable, zsh's setopt or options) is
    "unread", so its patterns are read with every option (_unglob). A line that may set extglob and writes a pattern
    of its syntax (`@(…)`, `!(…)`), or zsh's (`^x`, `x~y`, `x#`), is unreadable (ParseError): its patterns match more
    than these read."""
    found = set(more)
    plain = command.translate(_UNQUOTED)   # (each search below needs one of _GLOB_WORDS in it)
    for text in (command, plain) if any(w in plain for w in _GLOB_WORDS) else ():
        for m in _SHOPT.finditer(text):
            words = m.group(1).split()
            if any(re.fullmatch(r"-[a-z]*s[a-z]*", w) for w in words):
                found |= {w if re.fullmatch(r"[A-Za-z_]\w*", w) else "unread" for w in words if not w.startswith("-")}
        found |= {n for m in _BASHOPTS.finditer(text) for n in (m.group(1).split(":") if m.group(1) is not None
                                                                 else ["unread"])}
        if "GLOBIGNORE" in text:
            found.add("dotglob")
    found &= _GLOB_OPTIONS | {"unread"}
    if found & {"extglob", "unread"} and _EXTGLOB.search(command) or "unread" in found and _ZSH_OPTIONS.search(
            command) and re.search(r"(?:^|[\s/])\^|\w~|\S#", command):
        raise ParseError("a pattern of extglob's syntax is not supported")
    return frozenset(found)


def _globs_set(cmds):
    """The glob options the parsed commands set, their names read as the parser resolved them (`$'\\x73hopt' -s
    dotglob`, `o=dotglob; shopt -s $o`): shopt -s's, bash -O's, and "unread" for a name still unread, zsh's setopt,
    unsetopt or emulate, or a zsh started with options."""
    found = set()
    for c in cmds:
        name, args = c["argv"][0], c["argv"][1:]
        if name == "shopt" and any(re.fullmatch(r"-[a-z]*s[a-z]*", a) for a in args):
            found |= {a if re.fullmatch(r"[A-Za-z_]\w*", a) else "unread" for a in args if not a.startswith("-")}
        elif name in SHELLS:
            found |= {(a[2:] or b) if re.fullmatch(r"[A-Za-z_]\w*", a[2:] or b) else "unread"
                      for a, b in zip(args, args[1:] + [""]) if a[:2] in ("-O", "+O")}
        if name in ("setopt", "unsetopt", "emulate") or name == "zsh" and any(
                re.fullmatch(r"[-+]o|--\w.*|[-+]\w*[^cilsxvefdnu]\w*", a) for a in args):
            found.add("unread")
    return frozenset(found & (_GLOB_OPTIONS | {"unread"}))


def _unglob(text, options=(), work=None):
    """The names a pathname pattern may make: those its bracket expressions can make (_brackets), and with each of
    its components that has two characters of its own read as each name of GLOB_NAMES it matches, all at once
    (`~/.ss?/conf?g` is ~/.ssh/config; bash matches a leading dot only with a dot, so `*rc` isn't .bashrc, unless
    the line's `options`, shell options it sets, hold dotglob; nocaseglob matches in any case), at most 64 of them;
    [] when it makes none it can list.
    lean: a pattern of fewer characters of its own (`~/.ssh/*`), or one that stands for a name outside GLOB_NAMES, is
    no name here; list more names when a rule protects them. Linear in the pattern, charged to `work` (charge). With
    glob options the line sets in a way the parser can't read ("unread": _glob_options), a pattern that makes a name
    under some option it doesn't under the ones read is unreadable (ParseError)."""
    if work is not None:
        charge(work, len(text))
    if "unread" in options:
        read = _unglob(text, frozenset(options) - {"unread"}, work)
        if set(_unglob(text, ("dotglob", "nocaseglob"), work)) - set(read):
            raise ParseError("a pattern under a glob option the line sets in a way the parser can't read")
        return read
    made = _brackets(text)
    named = []
    for t in made + [text]:   # (and as a whole: a set _brackets reads otherwise, `[\\]_]`)
        parts = t.split("/")
        choices = [[p] + [n for n in GLOB_NAMES if (p[0] == "." or n[0] != "." or "dotglob" in options) and
                          len(n) >= fixed and _glob_fits(tokens, n, "nocaseglob" in options)]
                   if (bare := _bare(p)) != p and len(bare) > 1 and (tokens := _glob_tokens(p)) and
                   (fixed := sum(t is not _STAR for t in tokens)) > 1
                   else [p] for p in parts]
        named += ["/".join(c) for c in itertools.islice(itertools.product(*choices), 1, 64)]
    return list(dict.fromkeys(made + named))


def _brackets(text):
    """The names the bracket expressions of a pathname pattern can make, at most 16 (`authorized_key[s]` is
    authorized_keys, `[ab]` makes two), its other pattern characters kept; [] when it has none it can list (a negated
    set, a class such as [:alpha:], a range or a product of more)."""
    segments, sets, at = [], [], 0
    for m in _BRACKET.finditer(text, 0, text.rfind("]") + 1):   # (linear: past the last `]` none ends)
        if m.group(1) or "[" in m.group(2):
            return []
        chars = []
        for r in re.finditer(r"(.)-(.)|.", m.group(2), re.S):
            lo, hi = (ord(r.group(1)), ord(r.group(2))) if r.group(1) else (ord(r.group()),) * 2
            if hi - lo >= 16:
                return []
            chars += map(chr, range(lo, hi + 1))
        segments.append(text[at:m.start()])
        sets.append(list(dict.fromkeys(chars)))
        at = m.end()
    if not sets or math.prod(map(len, sets)) > 16:
        return []
    return ["".join(a + b for a, b in zip(segments, chosen)) + text[at:] for chosen in itertools.product(*sets)]


_KINDS = re.compile("|".join(f"(?P<{kind}>{rx.pattern})" for kind, rx in KINDS))   # all of KINDS in one search


def _kind(name):
    m = _KINDS.fullmatch(name)
    return m and m.lastgroup


def _takes(a, opts, flags):
    """The words wrapper option `a` may take, itself included: 2 for one its table names as taking a value, 1 for a
    flag, a `--x=v` or a cluster of flags (one ending in an option that takes a value takes the next word too, one with
    its value attached doesn't); (1, 2) for any other, which may be either."""
    if a in opts:
        return (2,)
    if a in flags or a.startswith("--") and "=" in a:
        return (1,)
    if re.fullmatch(r"-[A-Za-z0-9]{2,}", a):
        for k, c in enumerate(a[1:], 2):
            if "-" + c in opts:
                return (1,) if k < len(a) else (2,)
            if "-" + c not in flags:
                return (1, 2)
        return (1,)
    return (1, 2)


def _option_ends(args, start, opts, flags):
    """Each index in `args` where a command may start from `start`: past the options there (_takes reads one that may
    take a value both ways), or at a `--`'s end."""
    ends, todo, seen = [], [start], set()
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        if i < len(args) and args[i].startswith("-") and args[i] != "-":
            if args[i] == "--":
                ends.append(i + 1)
            else:
                todo += [i + n for n in reversed(_takes(args[i], opts, flags))]
        else:
            ends.append(min(i, len(args)))
    return ends


def _gh_order(args):
    """The order of gh's words as cobra reads them, as indexes into `args`: gh takes its options anywhere, so options
    before its command (`gh -X PUT api …`, `gh -R o/r pr merge 1`) are read after the words that name it and its
    first arguments (`gh api … -X PUT`, `gh pr merge 1 -R o/r`). Before it, cobra reads an option with no `=` (but
    --help and --version) as taking the next word."""
    i, lead = 0, []
    while i < len(args) and args[i].startswith("-") and args[i] != "--":
        takes = "=" not in args[i] and args[i] not in ("-h", "--help", "--version") and (
            args[i].startswith("--") or len(args[i]) == 2)
        lead += [i, i + 1][:1 + takes]
        i += 1 + takes
    if i >= len(args) or args[i] == "--":
        return list(range(len(args)))
    j = next((k for k in range(i, len(args)) if args[k].startswith("-")), len(args))
    return list(range(i, j)) + [k for k in lead if k < len(args)] + list(range(j, len(args)))


# uv's commands, and those of them with commands of their own (`uv tool run`, `uv pip install`), as uv 0.9 names them
_UV_COMMANDS = frozenset(("run", "init", "add", "remove", "version", "sync", "lock", "export", "tree", "format",
                          "auth", "tool", "python", "pip", "venv", "build", "publish", "cache", "self", "help"))
_UV_GROUPS = frozenset(("tool", "pip", "python", "cache", "self", "auth"))


def _uv_operands(args, i):
    """Each index from `i` on the first word of uv's `args` that is no option or option's value may be at, as _takes
    reads each option (UV_OPTS take a value, _UV_FLAGS don't, any other is read both ways); each word read once."""
    at, todo, seen = [], [i], set()
    while todo:
        k = todo.pop()
        if k in seen or k >= len(args):
            continue
        seen.add(k)
        if args[k].startswith("-") and args[k] not in ("-", "--"):
            todo += [k + n for n in _takes(args[k], UV_OPTS, _UV_FLAGS)]
        else:
            at.append(k)
    return sorted(at)


def uv_commands(args):
    """Each reading of uv's `args` with its options before its command left out, and those between a command with
    commands of its own and that one (`uv --directory /tmp tool --quiet run x` as `uv tool run x`), as (where its
    command is, where the rest starts) in `args`; none that leaves nothing out. uv takes its global options anywhere,
    and the rules read a command from its name."""
    for c in _uv_operands(args, 0):
        if args[c] in _UV_COMMANDS:
            for s in _uv_operands(args, c + 1) if args[c] in _UV_GROUPS else [c + 1]:
                if c or s > c + 1:
                    yield c, s


# the bin a package's name runs where it isn't the name's last part (`npx aws-cdk` runs cdk, `npx @railway/cli` railway),
# and a bin's second name: Vercel's vc, pnpm's pn
PACKAGE_BINS = {"netlify-cli": "netlify", "aws-cdk": "cdk", "firebase-tools": "firebase", "sequelize-cli": "sequelize",
                "@railway/cli": "railway", "@cygnuxlabs/tracekit": "tracekit", "vc": "vercel", "pn": "pnpm"}
# the options of yarn, pnpm and bun that take a value before the command (RUNNERS' own, without -p: yarn's --parallel)
_MANAGER_VALUED = {"pnpm": ("-C", "--dir", "-F", "--filter", "--package"),
                   "yarn": ("--cwd", "--package", "-j", "--jobs", "--from", "--include", "--exclude"),
                   "bun": tuple(_BUN_VALUED)}
# the commands each manager has (pnpm's from its CLI reference, with the npm commands it forwards; yarn's, classic and
# berry; bun's): any other first word is a script, or a command the manager runs by its name
_NPM_COMMANDS = ("access", "bugs", "deprecate", "dist-tag", "docs", "edit", "home", "info", "issues", "login", "logout",
                 "owner", "ping", "prefix", "profile", "repo", "s", "se", "search", "set-script", "show", "star", "stars",
                 "team", "token", "unpublish", "unstar", "v", "version", "view", "whoami")
_MANAGER_COMMANDS = {
    "pnpm": frozenset(_NPM_COMMANDS + (
        "add", "install", "i", "install-test", "it", "update", "up", "upgrade", "remove", "rm", "uninstall", "un", "link",
        "ln", "unlink", "dislink", "import", "rebuild", "rb", "prune", "fetch", "patch", "patch-commit", "patch-remove",
        "audit", "list", "ls", "ll", "la", "outdated", "why", "licenses", "exec", "run", "run-script", "start", "test",
        "t", "tst", "stop", "restart", "dlx", "create", "init", "publish", "pack", "deploy", "store", "config", "c", "set",
        "get", "root", "bin", "setup", "doctor", "env", "self-update", "server", "cache", "cat-file", "cat-index",
        "find-hash", "approve-builds", "ignored-builds", "sbom", "catalog", "recursive", "multi", "m", "completion",
        "help")),
    "yarn": frozenset(_NPM_COMMANDS + (
        "add", "install", "i", "remove", "upgrade", "up", "upgrade-interactive", "link", "unlink", "list", "ls", "outdated",
        "why", "licenses", "exec", "run", "dlx", "init", "publish", "pack", "global", "cache", "config", "bin", "check",
        "autoclean", "generate-lock-entry", "import", "lockfile", "workspace", "workspaces", "dedupe", "explain",
        "npm", "patch", "patch-commit", "plugin", "rebuild", "set", "stage", "unplug", "constraints", "fund", "tag",
        "help", "versions", "policies", "start", "test")),
    "bun": frozenset((
        "run", "test", "x", "repl", "exec", "install", "i", "add", "a", "remove", "rm", "update", "outdated", "link",
        "unlink", "pm", "build", "init", "create", "c", "upgrade", "publish", "patch", "audit", "info", "why", "completions",
        "feedback", "help", "getcompletes", "pack"))}


_NPM_ALIAS_PREFIX = re.compile(r"^(?:@[^/@]+/)?[^/@]+@npm:")
_PKG_VERSION_SEP = re.compile(r"(?<!^)@|==|>=|<=|~=|!=")


def package_bins(name, args, word):
    """The commands a run of a package manager's words may be, as (command, its arguments), so the rules read what runs
    from its name: the package a runner names (`word`, as written: `npx wrangler@3 delete`, `uvx tracekit==1.8 approvals
    approve a1`, `npx @railway/cli@3 delete`) as the bin it runs, without its version or scope, and what yarn, pnpm or
    bun runs by a word that isn't one of their own commands: a package's bin, a script, and for pnpm any command (`pnpm
    sudo ls`), also after their options and a `run`, `workspace NAME` or `workspaces foreach`; a `.sh` file bun runs is
    run by its own shell, as `sh` runs it (`bun x.sh`). An option they take a value for (`pnpm --filter vercel remove
    x`) has the value as its next word; any other may or may not, so it is read both ways. The words are read within
    the first 32."""
    folded = word.casefold()
    if "=" in folded or "@" in folded[1:]:
        if "@npm:" in folded:
            folded = _NPM_ALIAS_PREFIX.sub("", folded)
        spec = _PKG_VERSION_SEP.split(folded, 1)[0]
    else:
        spec = folded
    last = spec.rsplit("/", 1)[-1]
    bin_name = PACKAGE_BINS.get(spec) or PACKAGE_BINS.get(last) or last
    if bin_name and bin_name != name:
        yield bin_name, args
    elif name in _MANAGER_COMMANDS:
        valued, own, todo, seen = _MANAGER_VALUED[name], _MANAGER_COMMANDS[name], [0], set()
        while todo:   # each word a command may be at, once
            i = todo.pop()
            if i in seen or i >= min(len(args), 32):
                continue
            seen.add(i)
            a = args[i]
            if a.startswith("-"):
                todo += [i + 2] if a in valued else [i + 1] if "=" in a else [i + 1, i + 2]
            elif a == "workspace" and name == "yarn":
                todo.append(i + 2)
            elif a in ("run", "workspaces", "foreach", "recursive", "multi", "m"):
                todo.append(i + 1)
            elif name == "bun" and a.endswith(".sh"):
                yield "sh", args[i:]
            elif a.casefold() not in own:
                yield PACKAGE_BINS.get(a.casefold(), a.casefold()), args[i + 1:]


def bun_exec(args):
    """The scripts `bun exec` may run in Bun Shell, after bun's options and a `--`: its first word, and all its words
    joined as `sh -c` joins them (Bun's help doesn't say which it takes), or []."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in _BUN_VALUED else 1
    if args[i:i + 1] != ["exec"]:
        return []
    words = args[i + 1:]
    while words[:1] == ["--"] or words[:1] and words[0].startswith("-") and words[0] != "-":
        words = words[1:]
    return list(dict.fromkeys([words[0], " ".join(words)])) if words else []


def runner_at(name, args):
    """Each place in `args` the subcommand of runner `name` that runs a command may be (RUNNERS: `uv run`, `pnpm
    exec`), after the runner's own options, each with a value or not (`pnpm -r --filter x exec`, `npm -w a exec`),
    yarn's `workspaces foreach` or `workspace <name>` and pnpm's `recursive`, `multi` or `m`. The value of an option its
    table names (RUNNERS: `uv --directory run run x`) is never the subcommand, and a flag WRAPPER_FLAGS names takes
    none, here before the subcommand where both name it (yarn's -p); one that may be another option's value is read
    both ways. Each word read once: linear; [] for none (`npm test`)."""
    opts, flags = RUNNERS[name][1], WRAPPER_FLAGS.get(name, ())
    at, i, valued = [], 0, False   # (valued: the word before is an option, so this one may be its value)
    while i < len(args):
        a = args[i]
        lead = RUNNER_LEADS.get(name)
        if lead and a in lead and i + 1 < len(args) and args[i + 1] in RUNNERS[name][0]:
            at.append(i + 1)   # the subcommand's own word last: `hatch env run a-command` is `run a-command`
            if not valued:
                return at
            i, valued = i + 2, False
            continue
        if a in RUNNERS[name][0]:
            at.append(i)
            if not valued:
                return at
            i, valued = i + 1, False
            continue
        skip = 2 if name == "yarn" and (args[i:i + 2] == ["workspaces", "foreach"] or a == "workspace") or \
            a in opts and a not in flags else 1 if name == "pnpm" and a in ("recursive", "multi", "m") else 0
        if skip:
            i, valued = i + skip, False
            continue
        if not a.startswith("-") and not valued:
            return at
        valued = a.startswith("-") and a != "--" and "=" not in a and a not in flags
        i += 1
    return at


def _unwrap(name, args):
    """What a wrapper, or a runner's subcommand (args[0]: `uv run`), may run: each command, one at a time, the reading
    as flags first. An option neither its table nor WRAPPER_FLAGS names may take a value (`strace --user bob cmd`), so
    it is read both ways (_takes), as is a prefix of a long option (GNU's getopt_long and argparse take a unique one:
    `nice --a 3 id`, but a flag's whole name before a longer one's: strace's --summary)."""
    if name in WRAPPERS:
        opts, positional = WRAPPERS[name]
    else:
        _, opts, positional = RUNNERS[name]
        args = args[1:]
        if positional == "--":
            yield args[args.index("--") + 1:] if "--" in args else []
            return
    # GNU env takes any word with a = for an assignment (`=`, `=x`), also after --; bash's time keyword its assignments
    # (`NAME==1.8` after uvx, pipx or uv is a package at a version, not an assignment)
    assigns = (lambda a: "=" in a) if name == "env" else (lambda a: _ASSIGN.match(a) and not (
        name in ("uvx", "pipx", "uv") and a[_ASSIGN.match(a).end():].startswith("=")))
    starts, todo, seen = [], [0], set()
    while todo:   # each word a command may start at (the flag reading first), each position read once
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        a = args[i] if i < len(args) else None
        if a == "--":
            i += 1
            while name in ("env", "time") and i < len(args) and assigns(args[i]):
                i += 1
            starts.append(i)
        elif a is None or name == "command" and a in ("-v", "-V"):   # the end, or a lookup, not a run
            starts.append(None)
        elif name == "uv" and a == "-":   # `uv run -`: the Python script it reads from stdin
            starts.append(i)
        elif a.startswith("-") or name == "cmd" and a.startswith("/"):   # a bare `-` too (env - cmd: an empty environment)
            todo += [i + n for n in reversed(_takes(a, opts, WRAPPER_FLAGS.get(name, ())))]
        elif assigns(a) or name == "hatch" and a.startswith("+"):   # hatch run's +var=… matrix selection
            todo.append(i + 1)
        else:
            starts.append(i)
    if name == "dtach":   # its options may follow its socket (`dtach -c SOCKET -z CMD`)
        starts = [j for i in starts for j in (_option_ends(args, i + 1, opts, WRAPPER_FLAGS[name]) if i is not None
                                              else [None])]
        positional = 0
    for i in dict.fromkeys(starts):   # one at a time: the caller charges each before the next is copied
        inner = [] if i is None else args[i + positional:]
        if positional and inner[:1] == ["--"]:   # (getopt takes a `--` after the operands: `rustup run stable -- cargo`)
            inner = inner[1:]
        if name == "hatch" and inner:   # hatch run [ENV:]ARGS: the environment it runs the command in
            inner = [inner[0].split(":", 1)[-1]] + inner[1:]
        if name == "uv" and inner[:1] == ["-"]:   # `uv run -` is `python -`
            inner = ["python"] + inner
        if name == "dotenv" and inner[:1] == ["run"]:   # python-dotenv's: dotenv [-f FILE] run [--[no-]override] CMD
            yield inner
            k = next((k for k, w in enumerate(inner) if k and w not in ("--override", "--no-override")), len(inner))
            inner = inner[k + (inner[k:k + 1] == ["--"]):]
        yield inner
        if name == "dotenv" and inner[:1] == ["run"]:   # and as python-dotenv's `dotenv [-f FILE] run [--override] CMD`
            k = 1
            while inner[k:k + 1] in (["--override"], ["--no-override"]):
                k += 1
            yield inner[k:]


def _runs_of(name, args):
    """(kind, words) for what a debugger, sandbox, watcher, secret injector or namespace runner given `args` runs:
    ("argv", the command's words) or ("code", [the shell line it runs]). gdb: the words after --args, or its program
    with the arguments of an -ex `run`/`start`; lldb: the words after `--`, also after its program before it; bwrap:
    the command after its options (_bwrap); nodemon: --exec's line; infisical and doppler run: --command's line;
    `ip netns exec NS`: the command after the namespace."""
    out = []
    if name == "ip":
        return [("argv", args[3:])] if args[3:] else []
    if name in ("infisical", "doppler", "nodemon"):
        flags = ("--exec", "-x") if name == "nodemon" else ("--command",)
        for i, a in enumerate(args):
            value = args[i + 1] if a in flags and i + 1 < len(args) else a.partition("=")[2] if a.startswith(
                tuple(f + "=" for f in flags if f.startswith("--"))) else None
            if value is not None:
                out.append(("code", [value]))
        return out
    if name == "bwrap":
        return [("argv", w) for w in _bwrap(args)]
    valued = _LLDB_VALUED if name == "lldb" else _GDB_VALUED
    i, program, evals = 0, None, []
    while i < len(args):
        a = args[i]
        if name != "lldb" and a == "--args" or name == "lldb" and a == "--":
            words = args[i + 1:]
            out += [("argv", words)] if words else []
            if name == "lldb" and program is not None and words:
                out.append(("argv", [program, *words]))
            return out
        if a in valued:
            if a in ("-ex", "--eval-command", "-iex", "--init-eval-command", "-o", "--one-line"):
                evals.append(args[i + 1] if i + 1 < len(args) else "")
            i += 2
            continue
        if a.startswith(("--eval-command=", "--one-line=")):
            evals.append(a.partition("=")[2])
        elif not a.startswith("-") and program is None:
            program = a
        i += 1
    for e in evals if program is not None else ():   # gdb's `run ARGS` (r, start, starti), lldb's `run`/`r`
        if (m := re.fullmatch(r"\s*(?:run|r|start|starti|process launch(?: --)?)(?:\s+([\w\W]*))?", e)):
            try:
                out.append(("argv", [program, *shlex.split(m.group(1) or "")]))
            except ValueError:
                out.append(("code", [program + " " + (m.group(1) or "")]))
    return out


def _bwrap(args):
    """Each command bwrap given `args` may run: the words after its options, one of _BWRAP_TWO taking two words, one of
    _BWRAP_FLAGS none, any other one or none (read both ways), or after a `--`; each start read once."""
    starts, todo, seen = [], [0], set()
    while todo:
        i = todo.pop()
        if i in seen or i >= len(args):
            continue
        seen.add(i)
        a = args[i]
        if a == "--":
            starts.append(i + 1)
        elif a.startswith("--"):
            todo += [i + 3] if a in _BWRAP_TWO else [i + 1] if a in _BWRAP_FLAGS else [i + 1, i + 2]
        else:
            starts.append(i)
    return [args[i:] for i in sorted(set(starts)) if i < len(args)]


def _shell_mode(args, shell=""):
    """('c', script) for sh -c, ('stdin', None) when the shell reads its script from stdin (or a stream such as
    /dev/stdin or <( ), or -c without a script, as xargs bash -c runs it), else (None, its script file). Options after
    -c are skipped as the shell does: the script is the first operand. `shell`: the shell's name (_shell_takes)."""
    i, flags = 0, ""
    while i < len(args):
        a = args[i]
        if a in ("--", "-"):
            i += 1
            break
        if a[:1] not in ("-", "+") or len(a) == 1:   # an empty word is an operand too
            break
        if a[0] == "-" and not a.startswith("--"):
            flags += a[1:]
        i += 1 + _shell_takes(a, shell)
    if "c" in flags:
        return ("c", args[i]) if i < len(args) else ("stdin", None)
    if "s" in flags or i >= len(args) or _stream(args[i]):
        return "stdin", None
    return None, args[i]   # a script file


def _shell_takes(a, shell=""):
    """How many words after option word `a` of the shell named `shell` are its values: one for --rcfile, --init-file
    or zsh's --emulate, and one for each o or O in a cluster (`-o pipefail`, `-euo pipefail`, `-oc pipefail 'cmd'`,
    `+O extglob`), as bash reads them, and each T of mksh's (`-T /dev/tty`)."""
    if a in ("--rcfile", "--init-file", "--emulate"):
        return 1
    return sum(ch in "oO" or ch == "T" and shell in ("mksh", "lksh") for ch in a[1:]) if \
        a[:1] in ("-", "+") and not a.startswith("--") else 0


def _interactive(args, shell=""):
    """Whether a shell given `args` starts interactive, and so reads ENV: -i among its options (also bundled, -ic),
    or zsh's -o interactive and --interactive."""
    i = 0
    while i < len(args) and args[i][:1] in ("-", "+") and args[i] not in ("-", "--"):
        a = args[i]
        named = args[i + 1] if _shell_takes(a, shell) and i + 1 < len(args) else a
        if re.match(r"-[^-]*i", a) or a[0] == "-" and re.sub(r"[-_]", "", named).lower() == "interactive":
            return True
        i += 1 + _shell_takes(a, shell)
    return False


def _dash_c(args):
    """The value of -c/--command (also bundled, as in -lc), or None."""
    for i, a in enumerate(args):
        if a == "--":
            break
        long = next((f for f in ("--command", "--session-command") if a.startswith(f)), None)
        if long and a[len(long):len(long) + 1] == "=":
            return a[len(long) + 1:]
        if a == long or (re.fullmatch(r"-[A-Za-z]+", a) and "c" in a):
            rest = "" if long else a[a.index("c") + 1:]
            return rest or (args[i + 1] if i + 1 < len(args) else None)
    return None


def _split_string(args):
    """env -S: env's arguments with the string it splits in its place, as the words env reads again (its options,
    assignments and the command); None without -S. Unreadable (ParseError): a string with a backslash, $ or # (env's
    own escapes, variables and comments) or quotes that don't close."""
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "--":
        a = args[i]
        if a == "--split-string" or re.fullmatch(r"-[iv0]*S", a):
            text, rest = (args[i + 1] if i + 1 < len(args) else ""), args[i + 2:]
        elif a.startswith("--split-string="):
            text, rest = a[15:], args[i + 1:]
        elif re.fullmatch(r"-[iv0]*S.+", a, re.S):
            text, rest = a[a.index("S") + 1:], args[i + 1:]
        else:
            i += 2 if a in WRAPPERS["env"][0] else 1
            continue
        # lean: env's escapes, ${NAME} and # comments are not read; held until real commands use them
        if re.search(r"[\\$#]", text):
            raise ParseError("env -S with a backslash, $ or # is not supported")
        try:
            words = shlex.split(text)
        except ValueError as e:
            raise ParseError(f"env -S: {e}") from None
        flags = re.match(r"-([iv0]*)", a).group(1)
        return args[:i] + (["-" + flags] if flags else []) + words + rest
    return None


def _foreign_runs_text(shell, args):
    """Whether a FOREIGN_SHELLS shell runs commands from its line or stdin: -c (also in a cluster, -lc, but for
    PowerShell, whose options are words: -ExecutionPolicy), --command or PowerShell's -Command or -EncodedCommand (any
    prefix, any case), or no script file before them."""
    for a in args:
        if not a.startswith("-"):
            return False   # a script file
        name = a.lstrip("-").split("=", 1)[0].lower()
        if shell not in ("pwsh", "powershell") and re.fullmatch(r"-[a-z]*c[a-z]*", a) or name and (
                "command".startswith(name) or name == "ec" or "encodedcommand".startswith(name)):
            return True
    return True


# PowerShell's command-line parameters that take a value (powershell.exe's and pwsh's, with their documented short
# forms), each by any prefix of at least two letters too; -Command's and -File's own are read apart
_PS_CLI_VALUED = ("executionpolicy", "windowstyle", "version", "inputformat", "outputformat", "configurationname",
                  "workingdirectory", "custompipename", "settingsfile")
_PS_CLI_SHORT = ("ep", "ex", "w", "v", "if", "inp", "of", "o", "config", "wd")


def _powershell_command(name, args):
    """The words PowerShell (powershell, pwsh) runs as its command, to read as bash reads the PowerShell tool's line:
    those after -Command (-c, any prefix) or, for Windows PowerShell, from its first word that is no parameter (its
    default parameter is -Command; pwsh's is -File); None for a script file or an encoded command."""
    if name not in ("powershell", "pwsh"):
        return None
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-"):
            return args[i:] if name == "powershell" else None
        low = a.lstrip("-").split(":", 1)[0].lower()
        if low and "command".startswith(low):
            return args[i + 1:] or None
        if low in ("e", "ec", "f") or len(low) > 1 and ("encodedcommand".startswith(low) or "file".startswith(low)):
            return None
        i += 1 + (":" not in a and (low in _PS_CLI_SHORT or len(low) > 1 and any(
            v.startswith(low) for v in _PS_CLI_VALUED)))
    return None


def _kubectl_at(name, args):
    """Where kubectl's words start in `args` (program `name`'s words after its name) when `name` runs kubectl with them:
    microk8s's, k3s's and k0s's `kubectl` (k0s's `kc` too), the snap's microk8s.kubectl, kubecolor, and minikube's
    `kubectl` after its own options, its words after a `--` (minikube reads any option before it as its own); else
    None."""
    if name in ("microk8s.kubectl", "kubecolor"):
        return 0
    if name in ("microk8s", "k3s", "k0s") and (args[:1] == ["kubectl"] or name == "k0s" and args[:1] == ["kc"]):
        return 1
    if name == "minikube" and "kubectl" in args:
        k = args.index("kubectl") + 1
        return args.index("--", k) + 1 if "--" in args[k:] else k
    return None


def _as_node(name, args):
    """Node's words for Deno's or Bun's run of code (`deno eval CODE`, `bun -e CODE` or --eval, --print: `-e CODE`) or of
    its stdin (`deno run … -`, `bun run -`: `-`), so node's reading applies; None for any other (a script file, a
    package script, a subcommand)."""
    if name == "bun":
        code = next((text for _, text in _code_words("node", args)), None)
        return ["-e", code] if code is not None else ["-"] if any(
            args[k] == "run" and "-" in args[k + 1:] for k in runner_at("bun", args)) else None
    sub = next((i for i, a in enumerate(args) if not a.startswith("-")), None)
    if sub is None or args[sub] not in ("eval", "run"):
        return None
    rest = args[sub + 1:]
    if args[sub] == "run":
        return ["-"] if "-" in rest else None
    lines = [a for a in rest if not a.startswith("-")]   # (each word an option doesn't take: its code, read whole)
    return ["-e", "\n".join(lines)] if lines else None


def _npm_call(name, args):
    """The script of npx's -c/--call, or npm exec's after its own options (each place runner_at reads its subcommand:
    `npm -w a exec -c …`), among the options before the command it runs, or None."""
    opts, starts = (_NPX_OPTS, [0]) if name == "npx" else (_NPM_OPTS, [k + 1 for k in runner_at("npm", args)])
    for i in starts:   # (each scan stops at a word runner_at reads no further than: linear)
        while i < len(args) and args[i].startswith("-") and args[i] != "--":
            if args[i] in ("-c", "--call"):
                return args[i + 1] if i + 1 < len(args) else ""
            if args[i].startswith("--call="):
                return args[i][7:]
            i += 2 if args[i] in opts else 1
    return None


# PowerShell's Remove-Item by its name and its Windows aliases (rm and rmdir are read as bash's own), its parameters
# that take a path and the others that take a value, in lower case (Windows reads them in any case)
_PS_REMOVES = frozenset(("remove-item", "ri", "del", "erase", "rd"))
# rm and rmdir are Remove-Item's aliases too: read as it, with its `.` and `..` resolution, in a PowerShell tool's line
# (POWERSHELL) and wherever their words carry an option GNU rm refuses (-Force and -fo, -Recurse and -rec.., -ErrorAction)
POWERSHELL = contextvars.ContextVar("powershell", default=False)
# a path written from ~, a drive or a home or drive variable with `\` separators, one of its parts `.` or `..`
_WIN_DOT = re.compile(r"(?:~|\b[A-Za-z]:|\$env:\w+|\$\{env:\w+\}|\$home|\$\{home\}|\$userprofile|\$\{userprofile\}|%\w+%)"
                      r"(?:\\+[^\\\s;|&'\"()~$%]+)*\\+\.{1,2}(?=\\|[\s;|&'\")]|$)", re.I)   # no ~ $ % in a part: linear


@functools.lru_cache(maxsize=16)
def _windows_dot(source):
    """Whether `source` holds such a path (once per line, not once per rm on it)."""
    return _WIN_DOT.search(source) is not None
_PS_ONLY = re.compile(r"-(?:fo(?:r(?:c(?:e)?)?)?|re(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?(?::\$true)?|errora(?:c(?:t(?:i(?:o(?:n)?)?)?)?)?|ea|"
                      r"wh(?:a(?:t(?:i(?:f)?)?)?)?|confirm|literalpath|lp|path|verbose|include|exclude|filter)(?::.*)?", re.I)
_RM_RECURSIVE = re.compile(r"-(?:[a-z]{0,3}r[a-z]{0,3}|re(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)(?::\$true)?", re.I)   # (-r, -R, a short bundle with one, -Recurse's prefixes)
_PS_LISTS = frozenset(("get-childitem", "gci", "ls", "dir", "get-item", "gi"))   # (what a piped Remove-Item deletes)
_PS_ALL = re.compile(r"\*+(?:\.\*+)?")   # a -Filter or -Include value that matches every name
_PS_PATHS = frozenset(("-path", "-literalpath", "-lp", "-pspath"))
_PS_VALUED = frozenset(("-include", "-exclude", "-filter", "-credential", "-stream", "-erroraction", "-ea",
                        "-warningaction", "-wa", "-informationaction", "-infa", "-errorvariable", "-ev",
                        "-warningvariable", "-wv", "-informationvariable", "-iv", "-outvariable", "-ov", "-outbuffer",
                        "-ob", "-pipelinevariable", "-pv", "-progressaction", "-proga"))
_CMD_SWITCH = re.compile(r"//?[A-Za-z?]")   # a cmd builtin's switch (/s, /q; //s from Git Bash)


_HOME_ROOT = re.compile(r"~[\w.-]*|\$\{?(?:env:)?(?:home(?:path)?|userprofile)\}?|%userprofile%", re.I)   # (a home as a path's root)
_ROOTED = re.compile(r"[A-Za-z]:|[$%~]")


def _resolved(path):
    """The paths PowerShell's Remove-Item deletes for `path`, whose `.` and `..` parts it resolves (rm refuses them as
    its last part): `~/Documents/..` is `~`, `C:/Users/me/.` a home; above a home's own folder is the folder that holds
    homes (/Users, /home). A path with neither, or one that isn't from a root, `path` as it is."""
    parts = path.split("/")
    if len(parts) < 2 or not (parts[0] == "" or _ROOTED.match(parts[0])) or not {".", ".."} & set(parts[1:]):
        return [path]
    homes, stack = [parts[0]], []
    for p in parts[1:]:
        if p == "..":
            if stack:
                stack.pop()
            elif _HOME_ROOT.fullmatch(homes[0]):
                homes = ["/Users", "/home"]
        elif p not in ("", "."):
            stack.append(p)
    return [h + "/" + "/".join(stack) for h in homes]


def _narrows(args):
    """Whether a PowerShell listing's words narrow it: only -Filter or -Include (as written) with a value that is not
    all wildcards (`*`, `*.*`; of a list, every item) lists some of what it names; nothing else does."""
    for i, a in enumerate(args):
        key, colon, value = a.casefold().partition(":")
        if key in ("-filter", "-include"):   # (with no value after it, a pattern the line's glob expanded away)
            if colon or i + 1 < len(args):
                value = value if colon else args[i + 1]
            if not any(_PS_ALL.fullmatch(v) for v in value.split(",")):
                return True
    return False


def _removes(name, args, top=False, source=""):
    """The paths a delete that isn't rm removes (rm and rmdir too where they are Remove-Item's aliases: a PowerShell
    tool's line, `top`, not what a wrapper runs, or words with an option GNU rm refuses; or, in the line's own command,
    a path the `source` writes with a Windows separator and a `.` or `..` part: bash takes that for a file's name, and
    a tool that runs PowerShell behind a Bash call deletes the folder), folders whole, or None: rimraf's operands (its options are `-x`, `--x`
    or `--x=v`), cmd's `rd /s` (rmdir) and `del /s` (erase; its switches /x, //x from Git Bash), and those of PowerShell's Remove-Item (ri,
    del, erase, rd) given -Recurse in any case or a prefix of it (`-r`, `-Recurse:$true`): its -Path's and
    -LiteralPath's values and its positional words, a comma list split."""
    if name == "rimraf":
        return [a for a in args if not a.startswith("-")] or None
    if name in ("rd", "rmdir", "del", "erase") and any(a.lower() in ("/s", "//s") for a in args):
        return [a for a in args if not _CMD_SWITCH.fullmatch(a)] or None
    if name in ("rm", "rmdir") and (top and (POWERSHELL.get() or _windows_dot(source)) or
                                    any(_PS_ONLY.fullmatch(a) for a in args)):
        if not any(_RM_RECURSIVE.fullmatch(a) for a in args):
            return None
    elif name not in _PS_REMOVES or not any(
            re.fullmatch(r"-r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?(?::\$true)?", a, re.I) for a in args):
        return None
    paths, take = [], None
    for a in args:
        key, colon, value = a.partition(":") if a.startswith("-") else ("", "", "")
        if take is not None:   # the word after a parameter that takes a value: a path, or another value
            paths += a.split(",") if take else []
            take = None
        elif key:
            if key.lower() in _PS_PATHS | _PS_VALUED:
                if colon:
                    paths += value.split(",") if key.lower() in _PS_PATHS else []
                else:
                    take = key.lower() in _PS_PATHS
        else:
            paths += a.split(",")
    return [p for p in paths if p] or None


def _ssh_words(args):
    """The words ssh joins into the command its remote shell runs."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in SSH_OPTS else 1
    return args[i + 1:]


_SSH_COMMAND_OPTION = re.compile(r"(?is)\s*(?:proxy|local|knownhosts|remote)command\s*[=\s]\s*(.*)")


def _ssh_option_commands(args):
    """The commands ssh, scp or sftp's -o options give (ProxyCommand, LocalCommand, KnownHostsCommand, RemoteCommand:
    -o 'Key value', -oKey=value)."""
    for i, a in enumerate(args):
        value = args[i + 1] if a == "-o" and i + 1 < len(args) else a[2:] if a.startswith("-o") and len(a) > 2 else None
        if value is not None and (m := _SSH_COMMAND_OPTION.fullmatch(value)):
            yield m.group(1)


def _rsync_shells(args):
    """The remote shell commands rsync runs on this machine: -e VALUE (in a cluster too: -avze VALUE, -essh) and
    --rsh[=]VALUE."""
    for i, a in enumerate(args):
        if a == "--":
            return
        if a == "--rsh" or re.fullmatch(r"-[A-Za-z]*e", a):
            if i + 1 < len(args):
                yield args[i + 1]
        elif a.startswith("--rsh="):
            yield a[6:]
        elif m := re.fullmatch(r"(?s)-[A-Za-z]*?e(.+)", a):
            if not a.startswith("--"):
                yield m.group(1)


_VARIABLE_NAME = re.compile(r"\$\{?([A-Za-z_]\w*)")
# an expansion with an operator the parser reads as written: not a default, alternate or replacement (${X:-w}, ${X+w},
# ${X/a/b}), nor ${X} or ${#X}
_UNREAD_OPERATOR = re.compile(r"\$\{(?:!|[A-Za-z_]\w*(?!\w|:?[-=+?]|/|\})|(?:[0-9]+|[@*])(?![0-9]|:?[-=+?]|/|\}))")
_COVERAGE_VALUE_OPTS = {"--rcfile", "--source", "--omit", "--include", "--context", "--concurrency", "--data-file",
                        "--debug"}


def _find_execs(args):
    out, cur = [], None
    for a in args:
        if cur is None:
            if a in ("-exec", "-execdir", "-ok", "-okdir"):
                cur = []
        elif a in (";", "+"):
            if cur:
                out.append(cur)
            cur = None
        else:
            cur.append(a)
    return out


# the options deno must be given a value for, the next word when it isn't joined by `=` (bun's: _BUN_VALUED); an option
# whose value is optional takes it only joined by `=` (deno's --inspect, --lock, --env-file, --v8-flags)
_DENO_VALUED = {"--ext", "-c", "--config", "--import-map", "--cert", "--seed", "--location", "--conditions", "-L",
                "--log-level", "--preload", "--require", "--inspect-publish-uid", "--min-dep-age", "--node-modules-linker"}
_DENO_SUBCOMMANDS = {"eval", "test", "fmt", "lint", "check", "compile", "install", "uninstall", "cache", "info",
                     "doc", "bench", "task", "add", "remove", "upgrade", "completions", "types", "jupyter", "serve",
                     "repl", "init", "coverage", "publish", "outdated", "clean"}


def _skip_interp_opts(args, i=0, valued=INTERP_VALUE_OPTS):
    """Advance `i` past interpreter options (including `--opt val`); stops at `--`, `-`, or first non-option word."""
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        if args[i] == "--":
            return i + 1, True
        i += 2 if args[i] in valued else 1
    return i, False


def _code_arg(kind, args):
    """The program text an interpreter gets on its command line (-c code, -ccode, -e code, deno eval code, ...), or
    None; Perl and Ruby run each -e (-E) as one line of one program; sed's: _sed_options."""
    if kind == "awk":
        return _awk_program(args)
    if kind == "deno":
        i, ended = _skip_interp_opts(args, 0, _DENO_VALUED)
        if ended or i >= len(args) or args[i] != "eval":
            return None
        i, _ = _skip_interp_opts(args, i + 1, _DENO_VALUED)
        rest = args[i:]
        return "\n".join(rest) if rest and rest[0] != "-" and not _stream_name(rest[0]) else None
    lines = [code for _, code in _code_words(kind, args)]
    return ("\n".join(lines) if kind in ("perl", "ruby") else lines[0]) if lines else None


_SHORT_OPT = re.compile(r"-([A-Za-z]+)")


def _code_words(kind, args):
    """(the word's index, its program text) of each code option on an interpreter's command line, in order (code
    attached to its flag, -c"..." the word -c..., is that word's); Perl's and Ruby's up to a `--` after one."""
    flags, long, found = CODE_FLAGS[kind], LONG_CODE.get(kind, ()), False
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--" and found:
            return
        if a in long:
            yield from [(i + 1, args[i + 1])] if i + 1 < len(args) else []
            return
        if a.partition("=")[0] in long:
            yield i, a.split("=", 1)[1]
            return
        if m := _SHORT_OPT.match(a):
            for j, ch in enumerate(m.group(1)):
                if ch in flags:
                    if a[j + 2:] or i + 1 < len(args):
                        yield (i, a[j + 2:]) if a[j + 2:] else (i + 1, args[i + 1])
                        found = True
                    if kind not in ("perl", "ruby"):
                        return
                    break
                if ch in _VALUED[kind]:   # an option whose value is the rest of the word (-Mmodule, -rlib)
                    if not a[j + 2:]:
                        i += 1
                    break
        i += 1


# each interpreter's options that take the rest of their word as their value
_VALUED = {"python": "WXm", "node": "r", "bun": "rdl", "deno": "c", "perl": "MmIxdD", "ruby": "rIxCEFKT",
           "php": "dcz", "lua": "l"}


def _loaded(kind, args):
    """The code an interpreter's options other than its code flag load, before its script: (`code`, perl's -M or -m
    value, `use X;…`), (`module`, a module node's --import, --require, -r or --loader, or ruby's -r, names), (`held`,
    python's -X presite=, a module it imports first)."""
    for i, a in enumerate(args):
        if a == "--" or not a.startswith("-"):
            return
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if kind == "perl" and re.match(r"-[mM].", a, re.S):
            yield "code", a[2:].lstrip("-")
        elif kind == "node" and a in ("--import", "--require", "-r", "--loader", "--experimental-loader"):
            yield "module", nxt
        elif kind == "node" and a.startswith(("--import=", "--require=", "--loader=", "--experimental-loader=")):
            yield "module", a.split("=", 1)[1]
        elif kind == "ruby" and (a == "-r" or re.match(r"-r.", a, re.S)):
            yield "module", a[2:] or nxt
        elif kind == "python" and (a == "-X" and nxt.startswith("presite") or a.startswith("-Xpresite")):
            yield "held", nxt


# what inline Python that only parses data (a download's, #578) may use: the modules it may import, each with the names
# it may take from them (a module's attribute may be another module, `json.codecs`, which is how code reaches os)
_DATA_MODULES = {"json": {"load", "loads", "dump", "dumps"}, "csv": {"reader", "DictReader"},
                 "sys": {"stdin", "stdout", "stderr", "argv"}}
_DATA_BUILTINS = frozenset((
    "len int float str bool list dict tuple set range enumerate min max sum sorted any all zip repr print open "
    "ValueError KeyError IndexError TypeError").split())
_DATA_CALLS = frozenset(("json.load", "json.loads", "json.dump", "json.dumps", "csv.reader", "csv.DictReader")) | (
    _DATA_BUILTINS - {"ValueError", "KeyError", "IndexError", "TypeError"})
_READ_METHODS = ("read", "readline", "readlines")   # (of stdin, or of the file open() gives)
# the statements and expressions it is made of: no function, class, lambda, yield, await, walrus, global, raise,
# delete or starred form; a name it binds can't be used to call anything (_DATA_CALLS names only)
_DATA_NODES = tuple(getattr(ast, n) for n in (
    "Module Expr Import ImportFrom alias Assign AugAssign AnnAssign For If With withitem Pass Break Continue Try "
    "ExceptHandler Call keyword Attribute Name Constant Subscript Slice List Tuple Dict Set ListComp "
    "DictComp SetComp GeneratorExp comprehension UnaryOp UAdd USub Not Invert BinOp Add Sub Mult Div FloorDiv Mod Pow "
    "LShift RShift BitOr BitXor BitAnd BoolOp And Or Compare Eq NotEq Lt LtE Gt GtE Is IsNot In NotIn IfExp "
    "FormattedValue JoinedStr Load Store").split() if hasattr(ast, n))


def _opens_argv_for_reading(call, resolve):
    """Whether an open() call opens a command-line argument (the data file the line names) as text or bytes to read."""
    args = call.args
    if not 1 <= len(args) <= 2 or not isinstance(args[0], ast.Subscript) or resolve(args[0].value) != "sys.argv" or \
            any(k.arg not in ("mode", "encoding", "errors") or not isinstance(k.value, ast.Constant)
                for k in call.keywords):
        return False
    modes = args[1:] + [k.value for k in call.keywords if k.arg == "mode"]
    return len(modes) <= 1 and all(isinstance(m, ast.Constant) and m.value in ("r", "rb") for m in modes)


def _is_safe_python_data_eval(code):
    """Whether Python `code` only parses data and prints: it imports json, csv and sys and uses only their parsers
    and readers, stdin, the command-line arguments, the builtins of _DATA_BUILTINS and open of an argument to read,
    and binds no name that one of those goes by, so nothing in it runs a program, loads code, reaches a private
    attribute or writes a file. Code it can't parse is not."""
    if len(code) > 4096:
        return False
    try:
        nodes = list(ast.walk(ast.parse(code)))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    if not nodes or not all(isinstance(n, _DATA_NODES) for n in nodes):
        return False
    named = {}   # what each name an import gives is
    for n in nodes:
        if isinstance(n, ast.Import) and all(a.name in _DATA_MODULES for a in n.names):
            named.update((a.asname or a.name, a.name) for a in n.names)
        elif isinstance(n, ast.ImportFrom) and not n.level and n.module in _DATA_MODULES and all(
                a.name in _DATA_MODULES[n.module] for a in n.names):
            named.update((a.asname or a.name, f"{n.module}.{a.name}") for a in n.names)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            return False
    modules = {k for k, v in named.items() if v in _DATA_MODULES} | set(_DATA_MODULES)
    fixed = modules | _DATA_BUILTINS | set(named)   # (the names nothing may bind again)

    def resolve(node):
        if isinstance(node, ast.Name):
            return named.get(node.id, node.id)
        base = resolve(node.value) if isinstance(node, ast.Attribute) else None
        return base and f"{base}.{node.attr}"

    bound, based = set(), set()
    for n in nodes:
        if isinstance(n, ast.Name):
            if n.id.startswith("__") or isinstance(n.ctx, ast.Store) and n.id in fixed:
                return False
            if isinstance(n.ctx, ast.Store):
                bound.add(n.id)
        elif isinstance(n, ast.ExceptHandler):
            if n.name in fixed:
                return False
            bound.add(n.name)
        elif isinstance(n, ast.Attribute):
            if n.attr.startswith("_") or not isinstance(n.ctx, ast.Load):
                return False
            if isinstance(n.value, ast.Name) and n.value.id in modules:
                if n.attr not in _DATA_MODULES[named.get(n.value.id, n.value.id)]:
                    return False
                based.add(id(n.value))
            elif resolve(n.value) == "sys.stdin" and n.attr not in _READ_METHODS:
                return False
        elif isinstance(n, ast.Call):
            name = resolve(n.func) or ""
            if not (name in _DATA_CALLS or isinstance(n.func, ast.Attribute) and n.func.attr in _READ_METHODS) or \
                    name == "open" and not _opens_argv_for_reading(n, resolve) or \
                    name.partition(".")[0] in ("json", "csv") and not all(
                    isinstance(k.value, ast.Constant) for k in n.keywords) or any(k.arg is None for k in n.keywords):
                return False
    return all(n.id in bound or n.id in fixed and (n.id not in modules or id(n) in based)
               for n in nodes if isinstance(n, ast.Name))


def _is_data_interpreter(c):
    """Whether command `c` is Python given inline code that only parses data (_is_safe_python_data_eval), as
    `python3 -c 'import json,sys; print(json.load(sys.stdin))'`: a literal word (no expansion), directly (no wrapper),
    after no option but flags that take no value."""
    argv = c["argv"]
    if c["opaque"] or c["via"] or _kind(argv[0]) != "python" or any(
            isinstance(a, (_Expanded, _Expansion)) or getattr(a, "unknown", False) for a in argv):
        return False
    args = argv[1:]
    i = next((k for k, a in enumerate(args) if a.startswith("-c")), len(args))
    if any(_loaded("python", args)) or not all(re.fullmatch(r"-[IBusEqO]+", f) for f in args[:i]):
        return False
    code = _code_arg("python", args)
    return code is not None and not (c["glob"] and re.search(r"[*?\[]", code)) and _is_safe_python_data_eval(code)


def _data_url(url):
    """The text a data: URL holds (base64 or percent-encoded)."""
    head, _, data = url.partition(",")
    if head.endswith(";base64"):
        try:
            return base64.b64decode(data + "=" * (-len(data) % 4)).decode("utf-8", "replace")
        except ValueError:
            return ""
    return urllib.parse.unquote(data)


def _awk_program(args):
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "--source"):
            return args[i + 1] if i + 1 < len(args) else None
        if a in ("-f", "--file") or a.startswith("--file="):
            return None
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if not a.startswith("-") or a == "-":
            return a
        i += 2 if a in ("-F", "-v", "--field-separator", "--assign") else 1
    return None


def _sed_options(args, bsd):
    """(the script sed gets on its command line: its -e scripts joined by lines, else its first operand, None for none;
    the files its -f names) as GNU sed reads its words (options anywhere, long ones by a prefix, -i's suffix only
    attached, -l takes a number) or BSD sed does (bsd: options up to the first operand; -i and -I take the next word
    as the suffix when none is attached, as `-i ''` gives it; -l takes none)."""
    scripts, files, operands, i = [], [], [], 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--" or a == "-" or not a.startswith("-") or bsd and operands:
            operands += [a] if a != "--" else args[i:]
            if a == "--":
                break
            continue
        if a.startswith("--"):
            name, eq, value = a[2:].partition("=")
            long = next((o for o in ("expression", "file", "line-length") if name and o.startswith(name)), None)
            if long and not eq and i < len(args):
                value, i = args[i], i + 1
            (scripts if long == "expression" else files if long == "file" else []).append(value)
            continue
        j = 1
        while j < len(a):
            o, j = a[j], j + 1
            if o == "i" and not bsd:
                break
            if o in ("efiI" if bsd else "efl"):   # its value: the rest of the word, else the next word
                value = a[j:]
                if not value and i < len(args):
                    value, i = args[i], i + 1
                (scripts if o == "e" else files if o == "f" else []).append(value)
                break
    script = "\n".join(scripts) if scripts else None if files or not operands else operands[0]
    return script, tuple(files)


# BSD sed's bracket expression in a regular expression (compile_ccl): [^]…], with [:class:], [.x.] and [=x=] whole
_BSD_BRACKET = re.compile(r"\[\^?\]?(?:\[([.:=])(?:(?!\1\])[^\n])*\1\]|(?!\[[.:=])[^]\n])*\]")


def _sed_commands(script, bsd):
    """What a sed script does outside its text, as GNU sed reads it or BSD sed does (bsd: a regular expression's [...]
    may hold its delimiter, a label runs to the line's end, there is no e): ("w", file) for each file it writes (w,
    W and s///w, opened even when no line reaches them), ("r", file) for each it reads (r, R) and ("e", command) for
    each command it runs ("" for e alone and s///e, which run the pattern space). A script sed rejects is read on as
    far as it goes; each character is read once."""
    out, i, n = [], 0, len(script)

    def eol(k):
        k = script.find("\n", k)
        return n if k < 0 else k

    def part(k, d, brackets):   # (the index past an address's or s///'s part begun at k, whether `d` closed it)
        while k < n and script[k] != "\n":
            if script[k] == "\\":
                k += 2
            elif script[k] == d:
                return k + 1, True
            elif brackets and script[k] == "[":
                m = _BSD_BRACKET.match(script, k)
                if not m:
                    return eol(k), False
                k = m.end()
            else:
                k += 1
        return min(k, n), False

    while i < n:
        c = script[i]
        if c in "/\\":   # an address: /re/ or \cREc
            i = part(i + 1 + (c == "\\"), "/" if c == "/" else script[i + 1:i + 2], bsd)[0]
        elif c == "#":
            i = eol(i)
        elif c in "aic":   # text, to the first newline no \ escapes
            i += 1
            while i < n and script[i] != "\n":
                i += 2 if script[i] == "\\" else 1
        elif c in ":btTv":   # a label: GNU's ends at a blank or ;, BSD's at the line's end
            i += 1
            while i < n and script[i] in " \t":
                i += 1
            while i < n and script[i] != "\n" and (bsd or script[i] not in " \t\r\v\f;"):
                i += 1
        elif c in "rRwWe":   # a file or a command, to the line's end
            end = eol(i)
            arg, i = script[i + 1:end].strip(), end
            if c == "e" and not bsd or c != "e" and arg:
                out.append(("e" if c == "e" else "w" if c in "wW" else "r", arg))
        elif c in "sy" and script[i + 1:i + 2] not in ("", "\n", "\\"):
            d = script[i + 1]
            i, closed = part(i + 2, d, bsd and c == "s")
            if closed:
                i, closed = part(i, d, False)
            # its flags (and a w flag's file, read as the w command is)
            while closed and c == "s" and i < n and script[i] in "gpiImMe0123456789 \t":
                if script[i] == "e" and not bsd:
                    out.append(("e", ""))
                i += 1
        else:   # an address's line number, $, a separator, a brace, !, or a command that takes nothing
            i += 1
    return out


def _stream_name(path):
    """Whether a program's file operand is its stdin: `-` or a stream (_stream)."""
    return path == "-" or _stream(path)


def _program_files(args):
    """The files awk's or make's -f (--file, --makefile; attached too: -f-, --file=x) names."""
    out = []
    for i, a in enumerate(args):
        if a in ("-f", "--file", "--makefile") and i + 1 < len(args):
            out.append(args[i + 1])
        elif m := re.fullmatch(r"(?s)--(?:file|makefile)=(.*)|-[A-Za-z]*f(.+)", a):
            out.append(m.group(1) if m.group(1) is not None else m.group(2))
    return out


def _reads_stdin(kind, args):
    """An interpreter with no program on its command line reads it from stdin, as one given a stream for its script
    does (python3 /dev/stdin, perl -, awk -f -, sed -f /dev/fd/0)."""
    if kind == "awk":
        return any(_stream_name(f) for f in _program_files(args))
    if kind == "sed":
        return any(_stream_name(f) for bsd in (False, True) for f in _sed_options(args, bsd)[1])
    if _code_arg(kind, args) is not None:
        return False
    if kind in ("bun", "deno"):   # no script after their options and `run`: `run -`, a REPL, no operand, deno's others
        return _script_operand(kind, args) is None
    i = 0
    while i < len(args):
        a = args[i]
        if _stream_name(a):
            return True
        if a == "--":
            return i + 1 >= len(args) or _stream_name(args[i + 1])
        if not a.startswith("-") or (kind == "python" and a.startswith("-m")):
            return False   # a script file or a module
        i += 2 if a in INTERP_VALUE_OPTS else 1
    return True


def _ansi_c(text):
    """The text of $'text' as bash makes it: escapes decoded, an unknown one (\\z, a \\x or \\u without digits) kept
    with its backslash, and cut at its first NUL, which ends bash's C string (`r$'\\x00zz'm` is rm)."""
    def one(m):
        e = m.group(1)
        if e[0] in "xuU" and len(e) > 1:
            v = int(e[1:].strip("{}") or "0", 16) & (0xFF if e[0] == "x" else -1)   # \x makes a byte
            return chr(v) if v < 0x110000 else m.group()
        if e[0] in "01234567":
            return chr(int(e, 8) & 0xFF)
        if e[0] == "c" and len(e) > 1:   # a control character: ? is DEL
            return "\x7f" if e[1] == "?" else chr(ord(e[1].upper()) & 0x1F)
        return _ANSI.get(e, "\\" + e)
    return _ANSI_ESCAPE.sub(one, text).split("\0", 1)[0]


_SUBSCRIPT = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z0-9_]+\[|\]|\$\(|`")


def _subscript_substitution(text):
    """Whether a `$(` or backtick sits in an array subscript still open (`a[$(cmd)`, `` a[x`cmd` ``), in one pass (a
    regex that scans from each name to the next `]` took seconds over a long word)."""
    inside = False
    for m in _SUBSCRIPT.finditer(text):
        if m.group() in ("$(", "`"):
            if inside:
                return True
        else:
            inside = m.group() != "]"
    return False


_PRINTF_SPEC = re.compile(r"%%|%[-+ #0-9.]*[a-zA-Z]")


def _printf(args):
    """What printf prints given `args`: its format, escapes decoded (_ansi_c), with each %s given the next argument as
    it is and each %b with its escapes decoded (_echo_e, whose \\c ends the output), again while arguments remain;
    nothing for -v, which sets a variable. None for any other conversion (a width or precision, %c, %q, %(…)T …),
    whose output this doesn't model."""
    args = args[1:] if args[:1] == ["--"] else args
    if not args or args[0].startswith("-v"):
        return ""
    pieces, rest, out, used = re.split(f"({_PRINTF_SPEC.pattern})", args[0]), args[1:], [], 0
    if any(p not in ("%%", "%s", "%b") for p in pieces[1::2]):
        return None
    # (\c is no escape of a format: bash's printf prints it as written, and goes on)
    pieces[::2] = (_ansi_c(re.sub(r"\\(.)", lambda m: "\\\\c" if m.group(1) == "c" else m.group(), p, flags=re.S))
                   for p in pieces[::2])
    while True:
        for k, p in enumerate(pieces):
            if k % 2 == 0 or p == "%%":
                out.append(p if k % 2 == 0 else "%")
                continue
            arg, used = rest[used] if used < len(rest) else "", used + 1
            text, stop = (arg, False) if p == "%s" else _echo_e(arg)
            out.append(text)
            if stop:
                return "".join(out)
        if used >= len(rest) or len(pieces) == 1 or set(pieces[1::2]) == {"%%"}:
            return "".join(out)


_ECHO_ESCAPE = re.compile(r"\\(0[0-7]{0,3}|c|[1-7])|" + _ANSI_ESCAPE.pattern, re.S)


def _echo_e(text):
    """(What echo -e, sh's echo and printf's %b make of text, whether it ends the output there): _ansi_c's escapes,
    but an octal one is \\0 and up to three more digits (\\1 to \\7 stay as written, as bash's strtrans.c keeps them
    for echo), and \\c ends the output."""
    out, at = [], 0
    for m in _ECHO_ESCAPE.finditer(text):
        out.append(text[at:m.start()])
        at = m.end()
        if m.group(1) == "c":
            return "".join(out), True
        out.append(_ansi_c(m.group()) if not m.group(1) else m.group() if m.group(1) in "1234567" else
                   chr(int(m.group(1)[1:] or "0", 8) & 0xFF))
    return "".join(out) + text[at:], False


_SUBSTITUTION = re.compile(r"\$\(|`")


def _substitutions(text, ctx, via):
    """Read each command substitution in `text` (a `$(` or backtick), as bash runs them when it evaluates the text as
    an arithmetic subscript."""
    pos = 0
    while match := _SUBSTITUTION.search(text, pos):
        parser = _Parser(text, ctx, via)
        parser.i = match.start()
        if text.startswith("$(", parser.i):
            parser.dollar(False)
        else:
            parser.backtick()
        pos = parser.i


def _has_parameterized_index(text):
    """Find parameter expansion in a bracketed index with one forward scan."""
    inside = False
    i = 0
    while i < len(text):
        c = text[i]
        if c == "[":
            inside = True
        elif c == "]":
            inside = False
        elif inside and c == "$":
            if text.startswith("${", i) or (
                i + 1 < len(text) and text[i + 1] not in "({" and _NAME.match(text, i + 1)
            ):
                return True
        i += 1
    return False


# the patterns _Parser's word(), dollar(), unsafe() and emit() match most often, compiled once
_PARAMETER = re.compile(r"\$\{?([A-Za-z_]\w*|[0-9@*])")
_VARIABLE = re.compile(r"[A-Za-z_]\w*")
_INDIRECT = re.compile(r"\$\{!([A-Za-z_]\w*)")
_READ_VARIABLE = re.compile(r"\$\{?(!?)([A-Za-z_][A-Za-z0-9_]*)")
_CHECKED = re.compile(r"(?s)\$\{(\w+):\?.*")
_ALWAYS_EMPTY = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*(?::?\+|:(?![-=?+])[^:{}]*:0+|%%\*|##\*)\}")
_IFS_EXPANSION = re.compile(r"\$\{?IFS(?!\w)")
_PIP = re.compile(r"pip[0-9.]*")


class _Parser:
    def __init__(self, src, ctx, via, cost=None, base=None, within=None):
        """`cost`: what reading `src` spends of the budget (charge), its length unless given. `base`: where `src` starts
        in the line, which holds it verbatim (None: it doesn't, or the parse is an argv's); `within`: the span of the
        line `src` was read from (None: the line itself), where what this parser can't place belongs (_learned)."""
        self.s, self.i, self.ctx, self.via, self.heredocs, self.out, self.progs = src, 0, ctx, via, [], [], []
        self.base, self.within = base, within
        self.cwd_changed = False
        self.data = set()   # indexes in self.out whose data words are blanked when their step is cut
        self.data_steps = []
        self.gone = [{} for _ in range(12)]   # each second reading's text of the words in self.out it changes (None: gone)
        self.gone_weights = {}   # gone index -> distinct head weight when folded loop values share a gone slot
        self.pieces = []   # (a command's start and end in self.out, the loop values a reading of it is, gone's: flush)
        self.unwrapped = set()   # emit(): (pipeline, wrapper, what it may run) read where an option may take a value
        # the variables bash expands to a non-empty value here, which no second reading empties: $PWD (bash sets it),
        # one the line gave a literal (`D=build; rm -rf "$D"/`) and a for loop's over literal words, in its body;
        # self.blocks: the compound commands (if, while, until, for, select, { }) the parser is in, each (its keyword,
        # the variables it made known, forgotten at its end); only in a { } group does an assignment surely run before
        # what follows it. Each known one maps to the literals it may hold ([]: not known; IFS: bash's default, which
        # no assignment gives back)
        self.known, self.blocks = {"PWD": [], "IFS": []}, []
        self.fold_info = {}   # folded loop variables: name -> [(total, distinct_all, distinct_tail), ...] matching known[name]
        self.opened = []   # per block, where in ctx["cmds"] its commands start
        self.list_start = self.closed = 0   # list(): the and-or list being read, a block's opening a pipeline closed
        self.called = False   # simple(): the command calls a function (_Parser.call)
        self.said = {}   # (pipeline, stage) -> the text that stage prints, when the line gives it (simple)
        # word(): the word holds an expansion the parser can't read (unsafe); the variables this shell expands in it
        # (unknown: unsafe's `code` reading of the word, for code bash parses again)
        self.spliced, self.expanded, self.unknown, self.joined = False, frozenset(), False, False
        self.feeding, self.crafted = False, {}   # simple(): its input may be text the line makes; each pipeline's
        self.words_first = 0   # simple(): where in ctx["cmds"] what its words' substitutions run starts
        self.first_word = False   # simple(): the next word() is a command's first (word(): a drive path as bash reads it)
        # the stdin a command here inherits may be one the line moved: in code bash reads again (eval, sh -c, a
        # function, a script), and (sub) in a substitution of a later pipeline stage or a compound command's (`x |
        # eval "$(cat)"`, `{ …; } < f`); `piped`: simple's command is a later pipeline stage
        self.inherit, self.piped = bool(via), False
        self.line = (0, -1, False)   # line_substitutes': the last line it searched (start, end) and what it found
        self.charge(len(src) if cost is None else cost)

    def charge(self, n):
        charge(self.ctx["work"], n)

    def _mark_fold_unsafe(self):
        self.ctx["fold_unsafe"] = True
        if self.ctx["folded"]:
            raise _FoldAbort()

    def parser(self, text, via, cost=None):
        """A parser of `text`, placed where the line holds it verbatim (_At's `inner`), and within its span."""
        at, inner = _place(text)
        return _Parser(text, self.ctx, via, cost, inner[0] if inner and self.ctx["line"] is not None else None,
                       at or self.within)

    def where(self, text, start, end):
        """`text`, read from [start, end) of this parser's source, with its place in the line (_At) when the parser
        knows it; an expansion's word gets only `at`, the source its text is made from."""
        if self.base is None:
            return text
        raw, base = self.s[start:end], self.base
        if not isinstance(text, _Expanded):
            lit = _literal(raw)
            inner = None if not lit else (start, end) if raw == text else (start + 1, end - 1) if len(raw) > 1 and \
                raw[0] == raw[-1] and raw[0] in "'\"" and raw[1:-1] == text else None
            return _placed(text, (base + start, base + end), inner and (base + inner[0], base + inner[1]), lit)
        text.at = (base + start, base + end)
        return text

    def join_words(self, words):
        """`words` joined as eval or ssh joins them, placed (_At) when each is a word of the line as written: `inner`
        when the line holds the joined text as it is."""
        text = " ".join(words)
        if not words or not all(getattr(w, "lit", False) for w in words):   # (an expansion's text: not the line's)
            return text
        line, at = self.ctx["line"], (words[0].at[0], words[-1].at[1])
        return _placed(text, at, words[0].inner if len(words) == 1 else at if line is not None and
                       line[at[0]:at[1]] == text else None)

    def reading_pieces(self):
        """Whether loop values' own readings (pieces) are read: asked for (analyse) and not yet past the budget."""
        return bool(self.ctx.get("pieces")) and not self.ctx["pieces_cut"]

    def piece_charge(self, n):
        """Spend `n` on loop values' own readings (pieces), apart from the line's budget: whether any is still read
        (False once they would take the line past MAX_WORK, and none is: analyse)."""
        ctx = self.ctx
        if self.reading_pieces():
            ctx["piece_work"] += n
            ctx["pieces_cut"] = ctx["work"][0] + ctx["piece_work"] > MAX_WORK
            return not ctx["pieces_cut"]
        return False

    def list_at(self, at):
        """Where the and-or list holding self.out's word `at` starts (after _LIST_ENDS' word before it)."""
        while at and self.out[at - 1] not in _LIST_ENDS:
            at -= 1
        return at

    def stages(self, at, step):
        """Where a loop value's line (pieces) starts (step -1, from a command's start `at` in self.out) or ends (1,
        from its end): the words before or after it in its pipeline stage, and the whole stages next to it within
        PIECE_ROOM characters, in its and-or list (_LIST_ENDS)."""
        out, room, ends = self.out, PIECE_ROOM, _LIST_ENDS | {"|", "|&"}

        def edge(i):   # from a boundary `i` (a slice index), past the words of the stage there to its pipe or list end
            while (0 < i if step < 0 else i < len(out)) and out[i - 1 if step < 0 else i] not in ends:
                i += step
            return i
        at = edge(at)
        while (0 < at if step < 0 else at < len(out)) and out[at - 1 if step < 0 else at] in ("|", "|&"):
            nxt = edge(at + step)   # the next stage, with its pipe
            room -= sum(len(w) + 1 for w in (out[nxt:at] if step < 0 else out[at:nxt]))
            if room < 0:
                break
            at = nxt
        return at

    def line_substitutes(self):
        """Whether the line of the text that self.i is on holds a `$(` or a backquote (dollar's arithmetic check),
        each line searched once: searching it again for each `$((` on it was quadratic (a 63 KiB line took 1.75 s)."""
        start, end, found = self.line
        if not start <= self.i < end:
            start, end = self.s.rfind("\n", 0, self.i) + 1, self.s.find("\n", self.i)
            end = len(self.s) if end < 0 else end
            self.charge(end - start)
            found = bool(_LINE_SUBSTITUTION.search(self.s, start, end))
            self.line = start, end, found
        return found

    def unsafe(self, p, made, code=False):
        """Whether expansion `p` (as written) may be text the line makes and the parser can't read: a substitution's
        output where what it runs may make text (`made`, _prints: 2) or a file's bytes (`$(<f)`, `$(0<f)`), an indirect
        name (${!x}), a variable the line gives such text (unread_values), a positional parameter on a line that gives
        such text or a subscript as one ("@": positional). Never a number ($((…)), ${#X}, $?, $#, $$, $!) nor a literal
        the line gives. With `code` (text bash parses again as code: eval's words, sh -c's string, a trap's action, a
        heredoc or herestring a shell reads, a script the line writes), pessimistically: any value but a number, the
        digits a substitution prints (made 0), and a variable or parameter the parser reads as its one literal here
        (literal(): given on this list's straight line, not after a branch, loop, call or declare that may change
        it, nor one bash sets itself; expanded plainly, `$X` or `${X}`, and quoted or a literal bash neither splits
        nor globs: `X='*'; eval echo $X` isn't read)."""
        if p.startswith("$((") or _NUMBER.fullmatch(p):
            return False
        if "$(" in p or "`" in p:
            return made >= 1 if code else made == 2 or bool(_FILE_SUBSTITUTION.match(p))
        m = _PARAMETER.match(p)
        if not m or p.startswith("${!") or m.group(1) in self.ctx["unread_values"]:
            return True
        name = m.group(1)
        if self.known.get(name) and not self.ctx["any_set"]:
            if name == "@":   # a call's literal arguments, each a word ("$@") or split and globbed ($@)
                return code and not (_PLAIN_EXPANSION.fullmatch(p) and (
                    p.quoted or not any(_SPLIT_OR_GLOB.search(a) for a in self.known["@"])))
            return code and self.literal(p) is None
        if not _VARIABLE.fullmatch(name):   # a positional parameter
            return code or "@" in self.ctx["unread_values"]
        return code

    def literal(self, p):
        """The one literal a plain expansion `p` ($X, ${X}, $1) reads as here (word() puts it in the word), or None: a
        variable the parser knows one literal of (not on a line where any may be set, or that names IFS, where bash's
        splitting can't be told, nor one any reading of the line may give another value: reassigned), quoted, or one
        bash neither splits nor globs."""
        m = _PLAIN_VARIABLE.fullmatch(p)
        if not m or self.ctx["any_set"] or self.ctx["ifs_named"] or m.group(1) in self.ctx["reassigned"] or \
                m.group(1) in self.fold_info:
            return None
        v = self.known.get(m.group(1), ())
        return v[0] if len(v) == 1 and (p.quoted or not _SPLIT_OR_GLOB.search(v[0])) else None

    def ways(self, pieces):
        """Each expansion in `pieces` (text and _Expansions) and the texts it may expand to: its own values
        (_Expansion.values) or, a plain one's, each literal the line gives the variable (literal()'s conditions, a
        loop's words too), as written where the line sets it to a value the parser doesn't know ($PWD), else as written
        or empty; and where it is the variable's value, each word a ${F=w} on the line may have given it (dollar), and,
        of one it doesn't know here, each literal the line gave it (maybe(): after a command that may set any, a block,
        a loop, an array's elements; unquoted, bash splits one with a blank). One written alike takes one value
        throughout. None for an unread one."""
        known, out = {} if self.ctx["any_set"] else self.known, {}
        for p in pieces:
            if isinstance(p, _Expansion) and p not in out:
                if p.unread:
                    return None
                name = (m := _PLAIN_VARIABLE.fullmatch(p)) and m.group(1)
                if p.values is not None:
                    out[p] = p.values
                elif name not in known:
                    out[p] = (str(p), "")
                elif known[name] and not self.ctx["ifs_named"] and name not in self.ctx["reassigned"]:
                    if name in self.fold_info:
                        self._mark_fold_unsafe()
                    out[p] = tuple(known[name])
                else:
                    out[p] = (str(p),)
                if (self.ctx["defaults"] or self.ctx["given"]) and (n := _value_of(p)) and \
                        (more := (*self.ctx["defaults"].get(n, ()), *self.maybe(n, known))):
                    out[p] = tuple(dict.fromkeys(out[p] + more))
        return out

    def maybe(self, name, known):
        """The literals the line has given `name` so far where the parser doesn't know which one it holds here (not
        `known`, or the line names IFS or reassigns it): each may be its value, never dropped (ways(), word())."""
        if known.get(name) and not self.ctx["ifs_named"] and name not in self.ctx["reassigned"]:
            return ()
        return tuple(self.ctx["given"].get(name, ()))

    def array(self):
        """The elements of an array an assignment word gives (X=(…), X+=(…)), from its `(` to its `)`: each literal
        one's value (a [i]= subscript's too), and None for one an expansion, a pattern or a brace makes. $X is
        ${X[0]}, and a subscript may name any element: each may be the variable's value (ways(), maybe()). The flags
        word() sets are left as their elements' together (simple: what the variable may hold)."""
        self.i += 1
        self.out.append("(")
        values, spliced, unknown, joined = [], False, False, False
        while True:
            self.gap()
            if self.peek() == ")":
                self.i += 1
                self.out.append(")")
                self.spliced, self.unknown, self.joined = spliced, unknown or None in values, joined
                return values
            word = self.word()
            if word is None:
                raise ParseError("an array element the parser can't read is not supported")
            text, raw, g, expanded = word
            self.out.append(text)
            spliced, unknown, joined = spliced or self.spliced, unknown or self.unknown, joined or self.joined
            if (sub := re.match(r"\[[^]$`]*\]\+?=", raw)) and not re.search(r"[$`*?[{\\'\"]", raw[sub.end():]):
                values.append(raw[sub.end():])
            else:
                values.append(None if sub or g or expanded else text)

    def combine(self, pieces, ways):
        """Each text `pieces` makes as its expansions take their `ways` (ways()) at once (_assignments), in order, each
        but the first (the text read) charged; None past MAX_READINGS."""
        picks = _assignments(ways)
        if picks is None:
            return None
        self.charge((len(picks) - 1) * sum(map(len, pieces)))
        return list(dict.fromkeys("".join(v[p] if isinstance(p, _Expansion) else p for p in pieces) for v in picks))

    def reassign(self, name):
        """`name` gets a value the parser doesn't follow (${X:=…}, arithmetic, {X}<): not the literal this reading knew,
        nor in any other (a heredoc's body, a prompt's or eval's text is read by a parser of its own) for the rest of
        the line (literal())."""
        self.known.pop(name, None)
        self.fold_info.pop(name, None)
        self.ctx["reassigned"].add(name)
        if name == "IFS":
            self.ctx["ifs_values"].append(None)

    def arith_sets(self, text):
        """Arithmetic text assigns the names it does (`$((X=1))`, `${s:i++}`): a number now, not the literal the line
        gave them. One whose name an expansion builds (`$(($Y$W=1))` may set IFS) may be any: every variable and IFS
        are unknown from here. Either, or an expansion in it that assigns or lists names (bash expands those first),
        leaves this command and the rest of the line unread (simple)."""
        for m in _ARITH_SETS.finditer(text):
            self.reassign(next(filter(None, m.groups())))
            self.ctx["assigns"] = True
        if re.search(r"[$`]", text) and re.search(r"(?<![=!<>])=(?!=)|\+\+|--", text):
            self.ctx["any_set"] = self.ctx["ifs_named"] = self.ctx["assigns"] = True
            self.ctx["ifs_values"].append(None)
        if "$" in text and (_ASSIGNS.search(text) or _NAME_LIST.search(text)):
            self.ctx["assigns"] = True

    def positional(self, words):
        """Words the line gives as $1 and the rest (set's operands, a call's, a script's or sh -c's arguments): text it
        makes (`set -- "$(printf …)"; : $(($1))`) makes every positional parameter unread ("@": unsafe, and analyse's
        arithmetic check); a part of a subscript, or a parameter the parser doesn't know, joined ("@": joined_values:
        `set -- 'a[$' '(x)]'; : $(($1$2))`). A whole literal subscript is read as word() reads any."""
        if any(isinstance(w, _Spliced) for w in words):
            self.ctx["unread_values"].add("@")
        if any(re.search(r"[][$`]", w) for w in words):
            self.ctx["joined_values"].add("@")

    def peek(self, k=0):
        return self.s[self.i + k:self.i + k + 1]

    def at(self, text):
        return self.s.startswith(text, self.i)

    def enter(self):
        self.ctx["depth"] += 1
        if self.ctx["depth"] > MAX_DEPTH:
            raise ParseError("nested too deeply")

    def leave(self):
        self.ctx["depth"] -= 1

    def open_block(self, block, at=()):
        """`at`: the pipeline stage (pid, stage) the block's opening word is in, whose input its commands read."""
        self.blocks.append(block)
        self.opened.append((len(self.ctx["cmds"]), at))

    def close_block(self):
        """The innermost block ends: what it made known is forgotten, and where its and-or list began goes back to
        list() (a block sent to the background runs from its opening). -> (where in ctx["cmds"] its commands start,
        open_block's `at`)."""
        _, names, opened = self.blocks.pop()
        for name in names:
            self.known.pop(name, None)
            self.fold_info.pop(name, None)
        self.closed = min(self.closed, opened)
        return self.opened.pop()

    def reach(self, start, pid, stage):
        """The commands from ctx["cmds"][start] on print into the pipeline stage (pid, stage), or read its input
        (`reaches`): a block's or subshell's that stage is (a { } group's or a loop's opening word and its closing word
        are each in one: `env | { x; curl …; } | y`), or a substitution's in a word of it."""
        for c in self.ctx["cmds"][start:]:
            c.setdefault("reaches", []).append((pid, stage))

    def nested(self, text, via, args=(), zero=()):
        if self.ctx.get("folded"):
            self._mark_fold_unsafe()
        self.ctx["placed"].append(("shell", *_place(text), self.within))
        # a new shell sets $PWD and IFS; a trap runs later, where $IFS still splits as it does here; a script given
        # literal `args` has them as $1 to $9 and "$@", as call() gives a function's, and sh -c's literal `zero` (the word
        # after its script) as $0. Code a shell of another grammar
        # reads (sh, dash, ksh: the nearest shell in `via`) is read as bash's only where it uses no operator bash alone
        # has (`&>` is a background job and a redirection in dash)
        if next((w for v in reversed(via) for w in [v.split(" ", 1)[0]] if w in SHELLS), None) in _POSIX_SHELLS and \
                _BASH_ONLY.search(text):
            raise ParseError("an operator only bash has, in code another shell reads, is not supported")
        known = {k: v for k, v in self.known.items() if k in (("IFS",) if via[-1:] == ["trap"] else ("PWD", "IFS"))}
        if args and not any("$" in a or "`" in a for a in args):
            known.update({str(i): [a] for i, a in enumerate(args[:9], 1)}, **{"@": list(args)})
        if zero and not any("$" in a or "`" in a for a in zero):
            known["0"] = list(zero)
        self.positional(args)
        key = (text, tuple(via), frozenset(known), tuple(args), tuple(zero))
        if key in self.ctx["nested"]:   # the same text read the same way again (each reading's eval): the same commands
            return
        self.ctx["nested"].add(key)
        self.charge(NESTED_COST)
        p = self.parser(text, via)
        p.known = known
        p.script()

    def code(self, cmd, words):
        """The text `words` give as code bash parses again (eval's words, sh -c's script, a trap's action, a git alias):
        one holding a value the parser can't name (unsafe's `code` reading: `eval "echo $(printf …)"`, `eval "$1"`,
        `eval "echo $(< f)"`), or a pattern on a line that makes files (`eval echo *`), makes `cmd` opaque; so does a
        variable in one that the line gives such a value later in its order (analyse: a loop's next turn, a function's
        later call)."""
        if any(isinstance(w, _Spliced) or getattr(w, "unknown", False) or
               getattr(w, "glob", False) and self.ctx["files"] for w in words):   # (a pattern may name a file it made)
            cmd["opaque"] = True
        self.ctx["code_names"].append((cmd, {n for w in words if isinstance(w, _Expanded) for n in w.names}))
        return self.join_words(words)

    def script(self):
        self.list(None)
        self.flush()
        if self.heredocs:
            raise ParseError(f"heredoc {self.heredocs[0]['delim']} not terminated")

    def flush(self):
        if self.out[-1:] == [";"]:   # the separator list() put after the last pipeline; a `;` word before it stays
            self.out.pop()
        gones_w, more = {}, []
        for gi, g in enumerate(self.gone):
            if g:
                k = frozenset(g.items())
                w = self.gone_weights.get(gi, 1)
                if k not in gones_w or w > gones_w[k]:
                    gones_w[k] = w
        gones = [dict(k) for k in gones_w]
        self.progs = list(dict.fromkeys(self.progs))   # each reading of a command names its program again
        out_cost = 2 * sum(map(len, self.out))
        for k, w in gones_w.items():
            self.charge(out_cost * w)   # each reading's line, here and again for the code (analyse)
            more += _lines_without(self.out, self.progs, dict(k))
        self.ctx["lines"] += _lines(self.out, self.progs) + more
        self.ctx["kept_batches"].append((self.out.copy(), self.progs.copy(), self.data_steps.copy(), gones))
        # each loop value's reading (pieces): in each and-or list, one line of what its commands' readings change, with
        # their pipeline's stages around them (stages), read only in what the budget leaves (piece_charge)
        progs, values = set(self.progs), {}
        for at, begin, end, key, gone, dist in self.pieces:
            v = values.setdefault((at, key), [begin, end, {}, dist])
            v[0], v[1] = min(v[0], begin), max(v[1], end)
            v[2].update(gone)
            if dist > v[3]:
                v[3] = dist
        for begin, end, gone, dist in values.values():
            begin, end = self.stages(begin, -1), self.stages(end, 1)
            words = self.out[begin:end]
            if not self.piece_charge(2 * sum(map(len, words)) * dist):   # (here and again for the code: analyse)
                break
            at = [i - begin for i in range(begin, end) if i in progs]
            gone = {i - begin: t for i, t in gone.items()}
            self.ctx["piece_lines"] += _lines_without(words, at, gone)
            self.ctx["piece_batches"].append((words, at, [({i - begin for i in indexes if begin <= i < end}, step)
                                                          for indexes, step in self.data_steps], gone))

    def blank(self):
        s = self.s
        while self.i < len(s):
            if s[self.i] in " \t":
                self.i = _BLANKS.match(s, self.i).end()   # a run of them, in one step
            elif s.startswith("\\\n", self.i):
                j = self.i
                while s.startswith("\\\n", j):
                    j += 2
                # bash deletes it first, so the characters on either side join: (\⏎( is ((, <<\⏎-EOF is <<-EOF
                left, right = s[max(0, self.i - 2):self.i], s[j:j + 2]
                if any(left[k:] + right[:n] in _JOINED for k in range(len(left)) for n in range(1, len(right) + 1)):
                    raise ParseError("a backslash-newline inside an operator is not supported")
                self.i = j
            elif s[self.i] == "#":
                j = s.find("\n", self.i)
                self.i = len(s) if j < 0 else j
            else:
                break

    def gap(self):
        self.blank()
        while self.peek() == "\n":
            self.i += 1
            self.read_heredocs()
            self.blank()

    def list(self, end):
        """Commands up to `end`: None (the text's end), ")" or "esac" (a case arm's ;;, ;&, ;;& or the esac)."""
        self.enter()
        arm, start = end == "esac", None   # start: where the commands of the and-or list being read begin
        # a list nested in a pipeline (a subshell, a case arm) leaves the enclosing list's and-or state as it found it
        enclosing = self.list_start, self.closed
        while True:
            self.gap()
            if not self.peek() or self.peek() == ")" or arm and (self.at(";;") or self.at(";&") or
                                                               _ESAC.match(self.s, self.i)):
                break
            start = len(self.ctx["cmds"]) if start is None else start
            self.list_start = self.closed = start
            self.pipeline()
            start = min(start, self.closed)   # a block the pipeline closed: from the and-or list it opened in
            self.blank()
            if self.peek() == "&" and not self.at("&&"):   # the and-or list runs in the background: each command it
                for cmd in self.ctx["cmds"][start:]:      # runs, a block's from its opening, nested ones too
                    cmd["background"] = True
            if not (self.at("&&") or self.at("||")):
                start = None
            self.out.append(self.s[self.i:self.i + 2] if self.at("&&") or self.at("||") else
                            self.peek() if self.peek() in (";", "&") else ";")
            if self.at("&&") or self.at("||"):
                self.i += 2
                self.gap()
                if not self.peek() or self.peek() == ")":
                    raise ParseError("command expected after && or ||")
            elif self.at(";;") or arm and self.at(";&"):
                if not arm:
                    raise ParseError(";; outside a case arm")
                break
            elif self.peek() in (";", "&"):
                self.i += 1
            elif self.peek() not in ("\n", ")", ""):
                raise ParseError(f"unexpected {self.peek()!r}")
        if (self.peek() == ")") != (end == ")"):
            raise ParseError("unmatched )" if end is None else "missing )")
        self.i += end == ")"
        self.list_start, self.closed = enclosing
        self.leave()

    def case(self):
        """`case WORD in [(]PATTERN[|PATTERN]...) LIST ;; ... esac`, after its `case`: the word and the patterns are
        expanded (a substitution in them runs) and every arm is read, as each branch of an if is; what an arm assigns is
        not known after it (each arm is a block that may not run)."""
        self.enter()
        self.blank()
        if self.word() is None:
            raise ParseError("case without a word")
        self.gap()
        if (self.word() or (None, None))[1] != "in":
            raise ParseError("case without in")
        self.open_block(("case", [], self.list_start))
        while True:
            self.gap()
            if _ESAC.match(self.s, self.i):
                self.i += 4
                break
            self.i += self.peek() == "("
            while True:
                self.blank()
                if self.word() is None:
                    raise ParseError("a case pattern expected")
                self.blank()
                if self.peek() not in ("|", ")"):
                    raise ParseError("a case pattern without )")
                self.i += 1
                if self.s[self.i - 1] == ")":
                    break
            self.list("esac")
            self.i += next((len(op) for op in (";;&", ";;", ";&") if self.at(op)), 0)
        start, _ = self.close_block()
        self.leave()
        return start

    def define(self, name, at):
        """A function definition: `name() BODY` or `function name [()] BODY`, BODY a { } or ( ) group, read to its end
        without running it (its commands run where it is called, _Parser.call). Each definition is kept: a call reads
        every body the name was given on the line, as a condition may decide which one stands. A function named as a
        copying command (echo, cat …) is no longer one that only copies text (track_redefinitions)."""
        if name in _UNREAD_FUNCTIONS:
            raise ParseError(f"a function named {name} is not supported")
        if self.ctx["downloads"]:   # held as 1.5.3 held every function: TK-D002 reads the line's text, body before call
            e = ParseError("a function on a line that downloads is not read")
            e.cause = "download"
            raise e
        self.i = at
        self.gap()
        if self.peek() not in ("{", "("):
            raise ParseError("a function body that isn't a { } or ( ) group is not supported")
        start = self.i
        # a parser of its own, whose commands, lines and state go nowhere: the body only runs where it is called. It
        # spends the line's budget, its text charged once below
        dry = _Parser(self.s, {**self.ctx, "cmds": [], "lines": [], "refs": [], "written": [], "kept": [],
                               "kept_batches": [], "always_cut": [], "cut": [], "steps": [], "nested": set(),
                               "redefined": set(self.ctx["redefined"]), "functions": dict(self.ctx["functions"]),
                               "uncalled": {}, "calling": [], "placed": [], "programs": []}, self.via, cost=0)
        dry.i, dry.known = start, {}
        while True:
            dry.pipeline()
            if not dry.blocks:
                break
            dry.blank()
            dry.i += 2 if dry.at("&&") or dry.at("||") else dry.peek() in (";", "&")
            dry.gap()
            if not dry.peek() or dry.peek() == ")":
                raise ParseError("a function body without its end")
        if dry.heredocs:
            raise ParseError("a heredoc that starts on a function body's last line is not supported")
        self.i = dry.i
        self.charge(self.i - start)
        body = self.where(self.s[start:self.i], start, self.i)
        self.ctx["functions"].setdefault(name, []).append(body)
        self.ctx["uncalled"].setdefault(name, []).append(body)
        self.ctx["redefined"].add(name)

    def stable(self):
        """The known variables nothing after here may set again (_settings, of the rest of the text and every function
        body): entering a loop, those its later commands may change are no longer known in it, nor after it. Each
        text is read once (ctx's settings); each call costs the budget its known variables and bodies."""
        cache = self.ctx.setdefault("settings", {})
        bodies = [b for each in self.ctx["functions"].values() for b in each]
        self.charge(len(self.known) + len(bodies))
        if not any(v for k, v in self.known.items() if k not in ("PWD", "IFS")):
            return {}
        here = cache[self.s] if self.s in cache else cache.setdefault(self.s, _settings(self.s))
        inside = [cache[b] if b in cache else cache.setdefault(b, _settings(b)) for b in bodies]
        if here[1] >= self.i or re.match(r"\.\s", self.s[self.i:self.i + 2]) or any(b[1] >= 0 for b in inside):
            return {}
        names = set().union(*(b[0] for b in inside))
        positional = here[2] >= self.i or any(b[2] >= 0 for b in inside)
        return {k: v for k, v in self.known.items() if k not in ("PWD", "IFS") and v and not (
            positional if k.isdigit() or k == "@" else here[0].get(k, -1) >= self.i or k in names)}

    def call(self, name, args, via, cmd):
        """Read each body of function `name` as it runs when called with `args`: $1 to $9, "$@", $* and "$*" are the
        arguments when the call gives literals (else unknown, so a body that runs one is held), the caller's known
        variables are the body's. A call within its own body (recursion) or past 8 calls deep is unreadable (opaque)."""
        if self.ctx.get("folded"):
            self._mark_fold_unsafe()
        calling = self.ctx["calling"]
        if "trap" not in via:   # a trap's call runs later, when the shell (which may persist) may hold another body
            self.ctx["uncalled"].pop(name, None)
        if name in calling or len(calling) >= 8:
            cmd["opaque"] = True
            return
        known = {} if self.ctx["any_set"] else {k: v for k, v in self.known.items() if not (k.isdigit() or k == "@")}
        if not any("$" in a or "`" in a for a in args):
            known.update({str(i): [a] for i, a in enumerate(args[:9], 1)}, **{"@": list(args)})
        self.positional(args)
        calling.append(name)
        try:
            for body in self.ctx["functions"][name]:
                key = ("function", body, tuple(via), tuple(sorted((k, tuple(v)) for k, v in known.items())))
                if key not in self.ctx["nested"]:
                    self.ctx["nested"].add(key)
                    p = self.parser(body, via + ["function " + name])
                    p.known = dict(known)
                    p.script()
        finally:
            calling.pop()
        self.called = True

    def pipeline(self):
        self.ctx["pipes"] += 1
        pid, piped, stage = self.ctx["pipes"], False, 0
        while True:
            if not self.simple(pid, piped, stage):
                raise ParseError("command expected")
            piped, stage = True, stage + 1
            self.blank()
            if self.at("||"):
                return
            if self.at("|&"):
                self.i += 2
            elif self.peek() == "|":
                self.i += 1
            else:
                return
            self.out.append("|")
            self.gap()
            if self.ctx["steps"]:   # what that stage writes goes on to the next (_data_write)
                self.ctx["steps"][-1]["piped_on"] = True

    def simple(self, pid, piped=False, stage=0):
        # where it starts in self.out, and its and-or list (list_at); (where a redirection's target is, its slots)
        begin, seg, targets, src_start = len(self.out), None, [], self.i
        words, globs, names, strings, docs, idx, spans, here, exps = [], [], [], [], [], [], [], [], []
        first = len(self.ctx["cmds"])   # the commands its substitutions run, then its own, follow
        self.piped = piped
        # per word: .vanish, a pathname pattern, .cut, .slots, .alone, .full, a known variable in it (.given or .slots),
        # .readings
        vanish, patterns, cuts, slots, alones, fulls, givens, reads, parts = [], [], [], [], [], [], [], [], []
        splits = []   # per word: a value of an unquoted expansion in it has a blank (word(): self.splits)
        raws = []   # per word: its source, as written
        outs, ins = [], []   # the files this command's redirections write, and those they read
        into, others = [], []   # of outs, those its stdout goes to, and the rest
        consumed = loop_header = stdin_redirect = stdout_redirect = to_file = self.called = any_reads = False
        closed = None   # where the commands of a loop or group it ends start (its redirections are theirs)
        # bash reads a reserved word only where a command starts: after an assignment, a redirection or a word that
        # expands to nothing it is a program (`x= for`, `${X::0} then` run for and then), which is read too, as well as
        # the keyword; `function` there is held, and `f()` isn't a definition
        reserved = True
        dynamic = brace_unread = False   # brace_unread: the command is held (a brace kept as written, a split name, an
        # unquoted IFS it can't split at)
        values, unknown = [], []   # what its words' unquoted expansions may expand to, and the variables they read
        # whose literals the parser doesn't know there (word(): self.values, self.unknown_names)
        unread = False   # a word of it (a redirection's target too) has more readings than MAX_READINGS
        # a herestring holds an expansion the parser can't read (_Spliced), or a value it can't name (unsafe's code);
        # so does a loop's header (header_spliced: the former)
        spliced = unknown_string = header_unknown = header_spliced = header_joined = header_glob = False
        timed = 0   # how many leading words are an unquoted `time` and its -p or --: bash's keyword, so far
        # an assignment here runs whenever what follows it on the line does: outside compound commands but a { }
        # group, first in its list (not after && or ||, nor a pipeline stage), and no keyword but a { before it
        sure = (not self.blocks or self.blocks[-1][0] == "{") and (self.out[-1] if self.out else ";") in (";", "&", "(")
        assigns, header, assigned = [], [], []   # (name, its literal or None, +=); a loop header's literal words
        # (None: other); (name, the assignment word)
        header_blank = []   # the readings with a blank of the loop header's words an expansion joins

        def untime():   # the words so far only time what follows: read that as the command's start
            nonlocal timed
            if timed and timed == len(words):
                # the program time runs where time is no keyword: past a pipeline's start, or in a shell without one
                shells = [v.split()[0] for v in self.via if v.split()[0] in SHELLS]
                if stage or shells and shells[-1] in ("sh", "dash", "ash", "posh"):
                    self.emit(words[:timed], pid, self.via, names[:timed])
                del words[:], globs[:], names[:], idx[:], spans[:], vanish[:], patterns[:], cuts[:], slots[:], alones[:]
                del fulls[:], givens[:], reads[:], parts[:], splits[:], raws[:]
                timed = 0
        while True:
            self.blank()
            c = self.peek()
            if not c or c in "\n;|)" or (c == "&" and not self.at("&>")):
                break
            consumed = True
            if words and not loop_header and timed < len(words) and (m := _RUN_WORD.match(self.s, self.i)):
                # a run of arguments with no quote, expansion, pattern or brace, each followed by a blank and another
                # word (which this loop reads as any): each is its text, as word() and the rest of this loop read it,
                # read in one step
                escaped = set()
                while m:
                    raw = m.group(1)
                    text = self.where(_ESCAPE.sub(_ESCAPED, raw) if "\\" in raw else raw, m.start(1), m.end(1))
                    if raw != text:
                        escaped.add(text)
                    self.out.append(text)
                    words.append(text)
                    raws.append(raw)
                    idx.append(len(self.out) - 1)
                    spans.append((len(self.out) - 1, m.start(1), m.end(1)))
                    cuts.append((text,) * 6)
                    reads.append((text,))
                    parts.append(([text], {}))
                    end = m.end()
                    m = _RUN_WORD.match(self.s, end)
                n = len(words) - len(globs)
                for column, value in ((globs, False), (names, False), (vanish, False), (patterns, False),
                                      (splits, False), (slots, None), (alones, False), (fulls, True), (givens, False)):
                    column += [value] * n
                if escaped:
                    self.ctx["decoded"].update(_lower_name(t.rsplit("/", 1)[-1] or t) for t in escaped)
                self.i, reserved = end, False
                continue
            if not words and not loop_header and reserved and (m := _FUNCTION.match(self.s, self.i)):
                self.define(m.group(1) or m.group(2), m.end())
                continue
            if c == "(":
                untime()
                if words or loop_header or self.at("(("):
                    raise ParseError("unexpected ( (arithmetic and function definitions are not supported)")
                self.i += 1
                self.out.append("(")
                known = dict(self.known)
                self.list(")")
                self.known = known   # what the subshell sets stays in it
                self.out.append(")")
                continue
            # a redirection starts with a decimal (_REDIR's \d), {, & or an angle bracket
            m = _REDIR.match(self.s, self.i) if (c in "{&<>" or c.isdecimal()) and not (
                c in "<>" and self.peek(1) == "(") else None
            if m:
                reserved = False   # (`>f function x`: bash runs a program named function)
                if m.group(1)[:1] == "{":   # {X}<f gives X the descriptor's number
                    self.reassign(m.group(1)[1:-1])
                self.i = m.end()
                self.blank()
                start = self.i
                target = self.word()
                if target is None:
                    raise ParseError("redirection without a target")
                exps += self.exps
                brace_unread |= self.unsplit
                dynamic |= "$" in target[1] or "`" in target[1]
                self.out += [m.group(0), target[0]]
                if m.group(2) in ("<<", "<<-"):
                    if "$" in target[1] or "`" in target[1]:   # bash ends it at the word as written, unexpanded
                        raise ParseError("a heredoc delimiter with an expansion is not supported")
                    docs.append({"delim": target[0], "strip": m.group(2) == "<<-", "expand": target[0] == target[1],
                                 "via": self.via, "cmds": [], "data": False, "step": None, "known": dict(self.known)})
                    self.heredocs.append(docs[-1])
                elif m.group(2) == "<<<":
                    strings.append(self.where(target[0], start, self.i))
                    if self.ifs:   # bash doesn't split it: IFS's own characters are its text (`sh<<<"I="${IFS}rm …`)
                        strings.append(_IFS_VAR.sub(" \t\n", target[0]))
                    spliced |= self.spliced
                    unknown_string |= self.unknown
                    if not target[3]:
                        here.append((len(self.out) - 1, start, self.i))
                else:
                    # the name, and again with its expansions empty (self.cut) and each way they combine
                    unread |= self.readings is None
                    other = [t for t in dict.fromkeys(self.cut + (self.readings or ())) if t and t != target[0]]
                    self.ctx["more"] |= bool(other)
                    named = [target[0]] + other * self.ctx["readings"] + [t for texts in self.fill([self.slots], allow_fold=False)
                                                                          for t in texts]
                    if self.slots:   # (each literal a known variable in it may hold: its line too, below)
                        targets.append((len(self.out) - 1, self.slots))
                    if self.ifs:   # bash splits an unquoted $IFS's value out of the name: `>${IFS}f` writes f
                        at, was = [start] + [i for span in self.ifs for i in span] + [self.i], self.spliced
                        for a, b in zip(at[::2], at[1::2]):   # each piece, and with its expansions empty
                            if piece := self.relex(self.s[a:b]):
                                other = [t for t in dict.fromkeys(self.cut) if t]
                                self.ctx["more"] |= bool(other)
                                named += [piece[0]] + other * self.ctx["readings"]
                        self.spliced = was
                    # a brace expression that makes one word (`a{i..i}`) is that name; one that makes more is an
                    # ambiguous redirect, which bash doesn't write
                    named += [b[0] for t in named if (b := _brace(t, self.charge)) and len(b) == 1]
                    made = [c for t in named for c in _unglob(t, self.ctx["globopts"], self.ctx["work"])] \
                        if self.ctx["readings"] and target[2] else []
                    self.ctx["more"] |= bool(made)
                    self.charge(sum(map(len, made)))   # each name its pattern may make
                    named = list(dict.fromkeys(named + made))
                    self.ctx["refs"] += named
                    stdin_redirect |= m.group(2) in ("<", "<&", "<>")
                    writes = m.group(2) not in ("<", "<&") and not (
                        m.group(2) == ">&" and re.fullmatch(r"\d*-?", target[0]))
                    if writes:
                        self.ctx["written"] += named
                        if m.group(2) in (">>", "&>>"):   # appended to (engine._write_effects)
                            self.ctx.setdefault("appended", []).extend(named)
                        outs += named
                        stdout = m.group(2) in ("&>", "&>>") or \
                            m.group(1) in ("", "1") and m.group(2) in (">", ">>", ">|", ">&")
                        # (a name the line builds from text it can't read, or a pattern, may be any file's: "*")
                        (into if stdout else others).extend((n, m.group(2) in (">>", "&>>")) for n in
                                                            named + ["*"] * bool(target[2] or self.spliced))
                    elif not re.fullmatch(r"\d*-?", target[0]):
                        self.ctx["read"] += named
                    if m.group(2) in ("<", "<&", "<>"):   # a descriptor it duplicates: /dev/fd/N (_stream)
                        ins += ["/dev/fd/" + n for n in named] if m.group(2) == "<&" else named
                    if m.group(2) in ("&>", "&>>") or m.group(1) in ("", "1") and m.group(2) in (">", ">>", ">|", ">&"):
                        stdout_redirect = True
                        # stdout, the last one: into a file a literal names, not a descriptor, a device or a variable
                        # (a data file's name is one wherever the line is and whatever its folder: _data_write)
                        to_file = writes and not target[2] and (not target[3] or _DATA_FILE.search(target[0])) and \
                            (target[0].startswith("/") or not self.cwd_changed or _DATA_FILE.search(target[0])) and \
                            (target[0] == "/dev/null" or not re.search(r"(^|/)(dev|proc)/", target[0])) and \
                            not (self.ctx.get("persistent_target") and self.ctx["persistent_target"](target[0]))
                continue
            if loop_header == "for" and len(header) >= 2 and header[1] == "in":
                if (run := _PLAIN_LOOP_RUN.match(self.s, self.i)) is not None:
                    ws = run.group(0).split()
                    self.i = run.end()
                    self.out.extend(ws)
                    header.extend(ws)
                    continue
            start = self.i
            self.first_word = not words or timed and timed == len(words)
            text, raw, g, expanded = self.word()
            exps += self.exps
            brace_unread |= self.unsplit
            if raw != text:   # quotes, an escape or an expansion made it: a command of this name may hide its name
                self.ctx["decoded"].add(_lower_name(text.rsplit("/", 1)[-1] or text))
            if raw != self.s[start:self.i] and self.peek() in ("<", ">") and _REDIR_RAW.fullmatch(raw):
                raise ParseError("a backslash-newline inside a redirection is not supported")   # bash reads 2\⏎> as 2>
            self.out.append(text)
            if loop_header:
                # a word bash brace-expands is the words it makes (`for k in id_{rsa,x}`, `~/{.ssh,.aws}/*`), each a
                # literal or a pattern (below); one with $HOME or a variable the line gives one literal is read with
                # those in: as bash expands it, each word its braces make then read (`$HOME/{.ssh,"a b"}/*`), else,
                # where a word made so is a variable the line doesn't give (`d=/; $d{tmp,}` makes $dtmp), its text
                # expanded, where that has no blank or quote to misread (`$d/.{s,x}sh/*`)
                made = None if not g or "{" not in self.bare else self.header_braces(raw) if not (
                    "$" in raw or "`" in raw) else self.header_braces(raw, True) or (
                    self.header_braces(text, True) if not _HEADER_QUOTED_BAD.search(
                        _HOME_VARIABLE.sub("", text)) else None)
                if made is not None:
                    for piece, pattern in made:
                        header += self.header_pattern(piece) if pattern else [piece]
                        header_glob |= pattern
                    continue
                # a pattern, as written or with only $HOME and the variables the line gives one literal (word():
                # given) in it, is each name it matches (header_pattern)
                if g and not ("$" in (htext := _HOME_VARIABLE.sub("", text)) or "`" in htext):
                    header += self.header_pattern(text)
                    header_glob = True
                    continue
                # a word whose every expansion is a variable's one known literal (word(): given) is that literal; one
                # with none is its text, a `$` or backquote it quotes too (`for u in 'http://…$X'`: what curl gets)
                header.append(None if g or self.exps and ("$" in text or "`" in text or ("$" in raw or "`" in raw) and
                                                          not self.given) else text)
                if header[-1] is None and self.readings:   # (a word with a blank an expansion joins: track_values)
                    header_blank += [r for r in self.readings if _WS_RE.search(r) and
                                     not any(e in r for e in self.exps)]   # (none of its expansions as written)
                header_unknown |= self.unknown or self.spliced
                header_spliced |= self.spliced
                header_joined |= self.joined
                continue
            if raw == text and text in _KEYWORDS_AND_FUNC:
                untime()
            if not words and not reserved and raw == text and text in _KEYWORDS_ALL:
                self.emit([text], pid, self.via, [False])
            if not words and raw == text and text in KEYWORDS:
                sure = text == "{"   # the group's first command
                if text in ("while", "until"):   # its condition and body run again after the body's later commands
                    self.known = self.stable()
                    self.fold_info = {k: v for k, v in self.fold_info.items() if k in self.known}
                if text in ("if", "while", "until", "{"):
                    self.open_block((text, [], self.list_start), (pid, stage))
                elif text in ("fi", "done", "}") and self.blocks and self.blocks[-1][0] != "case":   # case() ends its own
                    start, at = self.close_block()
                    closed = start if closed is None else min(closed, start)
                    self.reach(start, pid, stage)
                    self.reach(start, *at)
                continue
            if not words and raw == text and text in ("for", "select"):
                loop_header = text   # the loop words are not run; `do` starts the body
                continue
            if not words and raw == text and text == "case":
                self.reach(self.case(), pid, stage)
                continue
            if not words and raw == text and text in ("function", "coproc"):
                raise ParseError(f"{text} is not supported")
            if not words and "[" in raw and _SUBSCRIPT_OPEN.match(raw):   # bash: a[ x ]=1 is a word
                raise ParseError("a subscript with a blank where a command starts is not supported")
            # within the word, as bash reads it; after the time keyword too (`time IFS= eval …`, `time x=$(…)`)
            if (not words or timed and timed == len(words)) and (m := _ASSIGN.match(raw)):
                reserved = False
                elements = self.array() if raw.endswith("=") and self.peek() == "(" else None   # X=(…), X+=(…)
                assigns.append((_ASSIGN_NAME.match(raw).group(), None if m.group(1) or expanded or elements is not None
                                else text.partition("=")[2], m.group().endswith("+=")))
                self.ctx["refs"].append(text)
                assigned.append((assigns[-1][0], text))
                if expanded:   # (an expansion made its value: env's check, emit)
                    self.ctx.setdefault("expanded_assigned", set()).add(assigns[-1][0])
                self.ctx["command_names_mutable"] |= bool(_COMMAND_NAME_ASSIGN.match(text))
                if (alias := _git_env_alias(text)) is not None:
                    self.nested(alias, self.via + ["git alias"])
                self.ctx["arith"] |= bool(m.group(1))   # bash evaluates the subscript: its names' values too
                if m.group(1):
                    self.arith_sets(m.group(1))
                    self.ctx["arith_names"].update(_arith_names(m.group(1)))
                    self.made_arithmetic(first, m.group(1))
                var, value, plus = assigns[-1]
                if var == "IFS":   # (None: a value the parser can't read; a prefix's too: eval, . and a function use it)
                    self.ctx["ifs_values"].append(None if plus else value)
                if value is not None or elements:
                    self.ctx["given"].setdefault(var, []).extend([value] if elements is None else
                                                                 [v for v in elements if v is not None])
                elif _GIT_ENV_KEY.fullmatch(var):   # a git config key an expansion makes: as written, as -c reads one
                    self.ctx["given"].setdefault(var, []).append(text.partition("=")[2])
                elif not m.group(1):
                    # its expansions all variables the line doesn't set (s=$HOME/.claude): as written, so a word that
                    # reads it reads what the direct form ($HOME/.claude/…) does
                    if self.exps and all((v := _PLAIN_VARIABLE.fullmatch(e)) and not v.group(1).isdigit()
                                         and v.group(1) not in self.set_names(assigned) for e in self.exps):
                        self.ctx["given"].setdefault(var, []).append(text.partition("=")[2])
                    if self.readings:   # one an expansion joins: each literal reading with a blank
                        self.ctx["given"].setdefault(var, []).extend(   # (bash splits it where X is unquoted: X=" rm"$Y)
                            v for r in self.readings for v in [r.partition("=")[2]]
                            if _WS_RE.search(v) and not any(e in v for e in self.exps))
                if self.ctx["namerefs"].get(var, 1) is None:   # the first assignment names its target
                    raise ParseError(f"an assignment through the nameref {var}, which has no target, is not supported")
                # what the variable now holds: text the line makes, or a value the parser can't name; and whether it
                # joins parameters the parser doesn't know (`Z=$X$Y`: arithmetic holds it, analyse's _made_text)
                if self.spliced or self.unknown:
                    self.ctx["unread_values" if self.spliced else "opaque_values"].add(var)
                if self.joined:
                    self.ctx["joined_values"].add(var)
                if var in _CODE_VARIABLES:   # an array (X=(…)) or X+=… is not read
                    self.code_variable(var, None if plus or self.peek() == "(" else value, self.via)
                continue
            values += self.values
            unknown += self.unknown_names
            if timed == len(words) and raw == text and (text == "time" or words and text in ("-p", "--")):
                timed += 1
            else:
                reserved = False
            pieces, ifs = None, self.ifs
            if raw in _ALL_ARGUMENTS and "@" in self.known and not self.ctx["any_set"]:
                # a function's arguments: "$@" is each one, "$*" all of them joined by a space; unquoted, bash splits
                # them, and globs them (one with a pattern character is left unread)
                items = [" ".join(self.known["@"])] if raw in ('"$*"', '"${*}"') else self.known["@"]
                if not raw.startswith('"'):
                    items = None if any(_GLOB_CHAR_RE.search(a) for a in items) else \
                        [w for a in items for w in a.split()]
                pieces = None if items is None else [shlex.quote(a) for a in items]
            if pieces is None and "{" in self.bare:   # an unquoted { outside substitutions: maybe a brace expansion
                # one _brace can't read, or beside a substitution (each word it makes runs it), is kept as written and
                # its command is unreadable (opaque), so the rules still read the rest; past the parse budget, the line
                try:
                    if _SUB_BRACE_RE.search(raw):
                        raise ParseError("a substitution in a word with a brace is not supported")
                    pieces = _brace(raw, self.charge, self.ctx["brace"] + len(raw))
                    if pieces is not None and ifs:   # lean: each word it makes would split again; held instead
                        pieces = None
                        raise ParseError("a brace beside an unquoted $IFS is not supported")
                    self.ctx["brace"] -= sum(len(p) + 1 for p in pieces or [raw]) - 1 - len(raw)
                except ParseError:
                    if self.ctx["work"][0] > MAX_WORK:
                        raise
                    brace_unread, ifs = True, []   # the word stays as written
                # an argument bash brace-expands is the words it makes; a command name it builds is unreadable
                if pieces is not None and not words:
                    g, pieces = True, None
            if ifs and pieces is None:   # bash splits the word at each (IFS is the default)
                at = [start] + [i for span in ifs for i in span] + [self.i]
                pieces = [self.s[a:b] for a, b in zip(at[::2], at[1::2])]
                brace_unread |= not words   # a name built so is an evasion: held, as before, and read
            if pieces is not None:
                self.out.pop()
            for text, raw, g, expanded in [(text, raw, g, expanded)] if pieces is None else \
                    filter(None, map(self.relex, pieces)):
                # `"$(command -v python)"`, `"$(which python3)"`: the path of the program it names, which runs it
                located = not words and pieces is None and self.ctx.get("located") and LOCATED.fullmatch(raw)
                if located:   # its one reading, a plain word's
                    self.ctx["located_read"] = True
                    text = located.group(1)
                    g = expanded = self.vanish = self.alone = self.spliced = self.unknown = self.joined = False
                    self.readings, self.parts, self.ways_, self.slots, self.full = (text,), [text], {}, None, True
                    self.expanded, self.splits, self.cut, self.given = frozenset(), False, (text,) * 6, False
                elif pieces is None and text == "" and self.alone:
                    self.out.pop()
                    continue
                if pieces is not None:
                    self.out.append(text)
                if located:
                    pass
                elif self.spliced or self.expanded or self.unknown or g:
                    text = (_Spliced if self.spliced else _Expanded)(text)
                    text.names, text.unknown, text.glob, text.joined = self.expanded, self.unknown, bool(g), self.joined
                    text.whole = not g and bool(self.exps) and all(p.quoted and not _ALL_ITEMS.match(p)
                                                                   for p in self.exps)   # ("$@": a word each)
                if pieces is None and not located:
                    text = self.where(text, start, self.i)
                words.append(text)
                raws.append(raw)
                dynamic |= "$" in raw or "`" in raw
                idx.append(len(self.out) - 1)
                spans.append(None if expanded or pieces is not None else (len(self.out) - 1, start, self.i))
                globs.append(g)
                names.append(g or (expanded and _name_unreadable(text)))
                vanish.append(self.vanish)
                patterns.append(bool(_GLOB.search(self.bare)))
                cuts.append(self.cut)
                reads.append(self.readings)
                any_reads |= self.readings is None or self.readings != (text,)
                splits.append(self.splits)
                parts.append((self.parts, self.ways_))
                slots.append(self.slots)
                alones.append(self.alone)
                fulls.append(self.full or not expanded)
                givens.append(self.given or self.slots is not None)
        # a command whose every expansion is a variable the line gives literals (one each, or a for loop's words) is
        # read in full as bash runs it (word(), fill): a name it builds is no longer unreadable, unless bash would split
        # or glob a value
        if dynamic and all(fulls) and not any(_SPLIT_OR_GLOB.search(v) for s in slots if s for p in s
                                              if isinstance(p, tuple) for v in self.known.get(p[0], ())):
            names = globs[:]
        # but a bare program name a variable gives (X=rm; $X …) only hides that name: it is read and still held, as a
        # name the line builds; a path (PY=.venv/bin/python; $PY …) is read
        if any(givens):
            names = [n or g and any("/" not in t or not _PLAIN_PATH.fullmatch(t)
                                    for t in ([w] if s is None else [x[0] for x in self.fill([s])]))
                     for n, g, w, s in zip(names, givens, words, slots)]
        # an IFS the command is given (IFS= eval …, IFS= . ./f, IFS= f) is the one what it runs in this shell splits and
        # joins with: not bash's default there
        outer = self.known
        if assigns and any(name == "IFS" for name, _, _ in assigns):
            self.known = {k: v for k, v in self.known.items() if k != "IFS"}
        # what read, mapfile or a loop is given may be text the line makes (variable_names, track_values): a
        # herestring or heredoc, what a substitution, process substitution or earlier stage runs makes, or a file the
        # line writes such text into (a download's too: made_files), opened here or by an exec before
        fed = bool(ins) and ("*" in self.ctx["made_files"] or any(base_name(f) in self.ctx["made_files"] for f in ins))
        self.feeding = bool(strings or docs) or self.crafted.get(pid, False) or fed or self.ctx["stdin_made"] or (
            first < len(self.ctx["cmds"]) and not _reads_only(self.ctx["cmds"][first:], self.ctx))
        for c in self.ctx["cmds"][closed:] if fed and closed is not None else ():   # a loop or group such a file feeds
            if c["argv"][0] in ("read", "mapfile", "readarray"):
                self.ctx["unread_values"].update(_read_names(c["argv"]))
        self.words_first = first
        cmds = self.emit(words, pid, self.via, names, any(globs)) if words else []
        if brace_unread and cmds:
            cmds[0]["opaque"] = True
        if (values or unknown) and cmds:   # held if bash may split them where the parser doesn't (_made_text)
            self.ctx["split_values"].append((cmds[0], values, unknown))
        self.progs += [idx[k] for k in _programs(words, cmds)]
        git_stdin_message = _git_stdin_message(words)
        # cat, tee, echo or printf into a file only copies text there: its herestring and echo's or printf's words
        # (and its heredoc, read_heredocs) are data, which the code leaves out.
        # lean: a later, separate call can still consume a file whose copied text this call cut; that later call is
        # evaluated as its own policy input.
        # (tee also when it copies a heredoc or herestring into data files with no redirection, none of them a
        # persistent target: what it prints on is read unless the pipeline goes on, `piped_on`)
        if words and words[0] in ("cat", "tee", "echo", "printf"):
            persistent = self.ctx.get("persistent_target") or (lambda t: False)
            copies = [a for a in words[1:] if not a.startswith("-")] if words[0] == "tee" else []
            data = (to_file or bool(strings or docs) and bool(copies) and all(
                _DATA_FILE.search(a) and not persistent(a) for a in copies)) and \
                not _redefined(self.ctx["redefined"], words[0])
        else:
            data = False
        # bash drops a word made only of expansions when they expand to nothing (an unset $X), joins an empty one into
        # the rest of its word ($X-rf is -rf), and under nullglob drops a pattern that matches nothing: read the command
        # in each of word()'s readings, and again without the patterns (self.cut). Its commands are also the ones that
        # read this command's stdin, heredoc and herestring (`| sh $X` is `| sh`). Of a command that only copies text
        # into a file, only the line.
        seen, as_written, read = {tuple(words)}, list(cmds), {}
        globbed, columns = any(patterns), None   # columns[k]: each word's cut[k]
        if (dynamic or globbed) and self.ctx["readings"]:
            columns = list(zip(*cuts)) or [()] * 6
            for k in range(12):
                key = (columns[k % 6], k > 5 and globbed)
                if key in read:   # the texts of an earlier reading: the same command, and the same line
                    self.gone[k].update(read[key])
                    continue
                texts = [None if v and not t or k > 5 and p else t   # None: gone
                         for t, v, p in zip(columns[k % 6], vanish, patterns)]
                kept = [i for i, t in enumerate(texts) if t is not None]
                # (a whole word's other texts are whole too: its expansions left are as quoted as before; a word as written: placed)
                alt = [words[i] if texts[i] == words[i] else _Whole(texts[i]) if getattr(words[i], "whole", False) and (
                    "$" in texts[i] or "`" in texts[i]) else texts[i] for i in kept]
                read[key] = [(idx[i], t) for i, t in enumerate(texts) if t != words[i]]
                self.ctx["more"] |= bool(read[key])
                self.gone[k].update(read[key])   # and the line (flush)
                if alt and tuple(alt) not in seen and not data:
                    seen.add(tuple(alt))
                    self.charge(sum(map(len, alt)))   # each reading is read as a command of its own
                    more = self.emit(alt, pid, self.via,
                                     [names[i] if texts[i] == words[i] else globs[i] or _name_unreadable(texts[i])
                                      for i in kept], any(globs))
                    cmds += more
                    self.progs += [idx[kept[j]] for j in _programs(alt, more)]
        # and as its words' expansions combine (word(): self.readings), where a word makes more than its uniform
        # readings above: each way those words combine, the others as written and as when theirs are empty; past
        # MAX_READINGS ways (a word's, or these words' together) the command is unread, held
        if any_reads or any(splits):
            if columns is None:
                columns = list(zip(*cuts)) or [()] * 6
            grown, joint, combos = [i for i, (r, c, w, sp) in enumerate(zip(reads, cuts, words, splits))
                                    if r and (sp or r != (w,) and not set(r) <= {w, *c})], {}, []
            for i in grown:   # an expansion written alike in two words takes one value in both (`cp "$f" "$f.bak"`)
                for p, values in parts[i][1].items():
                    joint.setdefault(p, values)
            unread |= None in reads or (each := _assignments(joint) if joint else [{}]) is None   # (no expansion: one way)
        else:
            grown, joint, combos = [], {}, []
        # a plain ${F=w} here (dollar) changes what F expands to after it: copies of one expansion that reads F, or a
        # variable named indirectly, take different values on either side of it, which one value per text (ways) can't
        # read (`--${F-f}${F=}${F-f}orce` is --force), so this command and the rest of the line are unread
        if exps:
            for name in {m.group(1) for p in exps if "=" in p for m in _PLAIN_ASSIGN.finditer(p)}:
                copies = collections.Counter(p for p in exps
                                             if p.startswith("${!") or re.search(rf"(?<!\w){name}(?!\w)", p))
                self.ctx["assigns"] |= any(n > 1 for n in copies.values())
        if grown and not unread and self.ctx["readings"]:
            self.ctx["more"] = True
            # (split as bash splits an unquoted expansion's value: a tuple of words, _fields)
            picks = [{i: _fields([(v[p], not p.quoted and v[p] != p) if isinstance(p, _Expansion) else (p, False)
                                  for p in parts[i][0]]) for i in grown} for v in each]
            self.charge(2 * len(picks) * sum(map(len, words)))   # each pick read with the others as written and empty
            combos = [[(None if alones[i] and not pick[i] else pick[i]) if i in pick else
                       None if rest is not words and vanish[i] and not rest[i] else rest[i] for i in range(len(words))]
                      for rest in (words, columns[2]) for pick in picks]
        if unread and cmds and not data:
            cmds[0]["opaque"], cmds[0]["unread"] = True, "readings"
        elif self.ctx["assigns"] and cmds and not data:   # (its readings are still read)
            cmds[0]["opaque"], cmds[0]["unread"] = True, "assigns"
        # and as bash runs it with each literal a known variable may hold (certain: `F=~/.x; cat "$F"` is `cat ~/.x`),
        # and with each name a bracket pattern can make (possible, as the empty readings: `cat key[s]` may be `cat keys`)
        self.ctx["more"] |= self.ctx["readings"] and globbed   # (a name a pattern makes, below)
        if combos or any(slots) or (globbed and self.ctx["readings"]):
            folded_slots = {i for i, s in enumerate(slots) if s and
                            any(isinstance(p, tuple) and p[0] in self.fold_info for p in s)}
            if folded_slots:
                if combos or any(k in folded_slots for k in (0, *_programs(words, cmds))) or \
                        any(any(isinstance(p, str) and " " in p for p in slots[i]) for i in folded_slots) or \
                        any(c["argv"][0] in ("cd", "pushd", "popd", "ln") for c in self.ctx["cmds"]) or \
                        any(c["argv"][0] in ("cd", "pushd", "popd", "ln") or
                            c["argv"][0] in _VARIABLE_SETTING_BUILTINS or c["argv"][0] == "getopts" or
                            _sets_with_v(c["argv"]) for c in cmds):
                    self._mark_fold_unsafe()
            extra = itertools.chain(  # built one at a time, each charged (below) before the next; None: a word gone
                ((None, texts, 1, 1, 0, 0) for texts in combos),   # (each with the loop values it reads, None for no value's)
                ((env, [w if t is None else None if not t and a else t for t, w, a in zip(texts, words, alones)],
                  tot, dist, gh, pt)
                 for env, texts, tot, dist, gh, pt in self.fill(slots, True, True, weighted=True)),
                ((None, words[:i] + [c] + words[i + 1:], 1, 1, 0, 0) for i, p in enumerate(patterns) if p and self.ctx["readings"]
                 for c in (_brackets(words[i]) if words[0] in _METADATA else
                           _unglob(words[i], self.ctx["globopts"], self.ctx["work"]))))
            glob = any(globs)
            k = 12
            for env, texts, tot, dist, gh, pt in extra:
                self.charge(len(texts) * tot)
                # each word's words in alt (kept: the word each is of): none for a word gone, the words bash splits a word
                # into (a tuple: fill's)
                if None in texts or tuple in map(type, texts):
                    kept = [i for i, t in enumerate(texts) if t is not None for _ in ((t,) if isinstance(t, str) else t)]
                    alt = [f for t in texts if t is not None for f in ((t,) if isinstance(t, str) else t)]
                else:
                    kept, alt = range(len(texts)), texts
                alt = [words[i] if f == words[i] else f for f, i in zip(alt, kept)]   # (a word as written: placed)
                # past the 4th, a literal's or a pattern's reading is the line of its values alone (flush's pieces), so a
                # loop over hundreds of words doesn't read its whole script again for each
                read = {idx[i]: " ".join(t) if isinstance(t, tuple) else t for i, t in enumerate(texts) if t != words[i]}
                if gh or pt:
                    if gh:
                        gi = k
                        self.gone += [{} for _ in range(gi + 1 - len(self.gone))]
                        self.gone[gi].update(read)
                        if gh > self.gone_weights.get(gi, 1):
                            self.gone_weights[gi] = gh
                    if pt and self.reading_pieces():
                        seg = self.list_at(begin) if seg is None else seg
                        self.pieces.append((seg, begin, len(self.out), (begin, k) if env is None else env, read, pt))
                elif k < 16 + len(combos):
                    self.gone += [{} for _ in range(k + 1 - len(self.gone))]
                    self.gone[k].update(read)
                elif self.reading_pieces():
                    seg = self.list_at(begin) if seg is None else seg
                    self.pieces.append((seg, begin, len(self.out), (begin, k) if env is None else env, read, 1))
                k += 1
                if alt and (key := tuple(alt)) not in seen and not data:
                    seen.add(key)
                    self.charge(sum(map(len, alt)) * dist)
                    w0 = self.ctx["work"][0]
                    more = self.emit(alt, pid, self.via, [names[i] if f == words[i] else
                                                          bool(_GLOB.search(f)) or _name_unreadable(f)
                                                          for f, i in zip(alt, kept)], glob)
                    if dist > 1:
                        self.charge((self.ctx["work"][0] - w0) * (dist - 1))
                    progs = _programs(alt, more)
                    if folded_slots:
                        folded_alt = {j for j, ki in enumerate(kept) if ki in folded_slots}
                        folded_vals = {alt[j] for j in folded_alt}
                        if any(j in folded_alt for j in progs) or \
                                any(c["word"] in folded_vals or c["argv"][0] in ("cd", "pushd", "popd", "ln") or
                                    c["argv"][0] in _VARIABLE_SETTING_BUILTINS or c["argv"][0] == "getopts" or
                                    _sets_with_v(c["argv"]) for c in more):
                            self._mark_fold_unsafe()
                    cmds += more
                    self.progs += [idx[kept[j]] for j in progs]
        # and a redirection's target as bash opens it with each literal a known variable in it may hold, with the words
        # that read only those variables in the same reading (`for f in a ~/.bashrc; do echo … >> "$f"; done` writes
        # ~/.bashrc): one reading a value, joined with the other commands' readings of it (flush's pieces), not each
        # way the line's variables combine
        # lean: a word that also reads another loop's variable is read as written there (`echo "$p" >> "$f"` over two
        # loops is not read with both values at once); read them together if a rule needs both
        for place, s in targets if self.reading_pieces() else ():
            names = sorted({p[0] for p in s if isinstance(p, tuple)})
            if any(n in self.fold_info for n in names):
                self._mark_fold_unsafe()
            for values in itertools.product(*(self.known.get(n, ()) for n in names)):
                env = dict(zip(names, values))
                read = {place: "".join(env[p[0]] if isinstance(p, tuple) else p for p in s)}
                for i, w in enumerate(slots):
                    if w and {p[0] for p in w if isinstance(p, tuple)} <= env.keys():
                        t = _fields([(env[p[0]], not p[1]) if isinstance(p, tuple) else (p, False) for p in w])
                        read[idx[i]] = None if not t and alones[i] else " ".join(t) if isinstance(t, tuple) else t
                if not self.reading_pieces():
                    break
                seg = self.list_at(begin) if seg is None else seg
                self.pieces.append((seg, begin, len(self.out), frozenset(env.items()), read, 1))
        self.known = outer
        # bash sets $_ to the last word of each simple command it runs, OPTARG to an option's value getopts reads: each
        # literal one may be the value later on the line (given), where TK-D012 also denies one in the action position
        if cmds:
            if self.fold_info and any(c["argv"][0] in ("cd", "pushd", "popd", "ln") for c in cmds):
                self._mark_fold_unsafe()
            given_ctx = self.ctx["given"]
            u_vals = given_ctx.setdefault("_", [])
            opt_vals = given_ctx.setdefault("OPTARG", [])
            for c in cmds:
                argv = c["argv"]
                w_last = argv[-1] if argv[1:] else c["word"]
                if "$" not in w_last and "`" not in w_last:
                    u_vals.append(w_last)
                if argv[0] == "getopts":
                    opt_vals.extend(o for w in argv[3:] if "$" not in (o := w[2:] if w[:1] == "-" else w) and "`" not in o)
        self.crafted[pid] = self.feeding or not _reads_only(self.ctx["cmds"][first:], self.ctx)
        # (assignments after the time keyword alone are the shell's own, as without it: `time N=PS4`)
        bare = [] if timed and timed == len(words) else words
        self.track_values(bare, cmds, assigns, loop_header and (loop_header, header, header_unknown, header_spliced,
                                                                header_joined, header_blank, header_glob, src_start),
                          sure and not dynamic, raws, (pid, stage))
        if not bare:   # assignments alone set the shell's own variables, not a command's environment
            self.ctx["assigned"] += assigned
        if self.called:   # a function may set any variable, IFS or the directory
            self.known = {}
            self.fold_info = {}
        marks = []
        if data:
            marks = here + ([s for s in spans[1:] if s] if words[0] in ("echo", "printf") else [])
            data_indexes = [i for i, _, _ in marks]
            self.data.update(data_indexes)
        else:
            data_indexes = []
        inert = bool(words) and words[0] not in self.ctx["functions"] and words[0] in (
            "cd", "pushd", "popd", "pwd", "ls", "mkdir", "true", ":") or \
            bool(words) and words[0] in ("echo", "printf") and "-v" not in words[1:] and not stdout_redirect
        step = {"inert": (data and not dynamic) or
                         (inert and not (stdin_redirect or docs or strings or loop_header or dynamic)),
                "marks": [(a, b) for _, a, b in marks] if not self.via else []}
        if data:   # the files it writes and its command, for a data file's text (_data_write)
            step["to"] = [n for n, _ in into] + [a for a in words[1:] if words[0] == "tee" and not a.startswith("-")]
            step["writer"] = cmds[0] if cmds else None
        if git_stdin_message:
            step["inert"] = False
            for cmd in cmds:
                cmd["data_stdin"] = True
        self.ctx["steps"].append(step)
        if data_indexes:
            self.data_steps.append((data_indexes, step))
        if data and cmds:
            if words[0] in ("echo", "printf"):
                self.ctx.setdefault("cut_data_words", []).append((step, cmds[0], list(range(1, len(words)))))
            else:
                self.ctx.setdefault("cut_data_stdin", []).append((step, cmds[0]))
        for d in docs:
            d["cmds"], d["data"], d["step"] = cmds, data or git_stdin_message, step
            d["always_data"] = git_stdin_message
        # the text this command writes into a file, for a later source or run of it (run_file): echo's words (as bash's
        # echo and as sh's or echo -e decode them), printf's output, or the herestring or heredoc cat or tee copies, each
        # with the newline it ends in; None: text the line doesn't give (an expansion in it the parser can't read, a
        # printf conversion it doesn't model). tee's text: what an echo or printf before it in its pipeline prints
        tee = [a for a in words[1:] if not a.startswith("-")] if words[:1] == ["tee"] else []
        files = into + [(a, "-a" in words or "--append" in words) for a in tee]
        text = None
        if words and words[0] in ("echo", "printf", "cat", "tee") and \
                not _redefined(self.ctx["redefined"], words[0]) and \
                not any(isinstance(w, _Spliced) or getattr(w, "unknown", False) for w in words):
            if words[0] == "echo":   # as written and decoded, whatever -e or -E says (bash under posix and xpg_echo
                # decodes despite -E), and as dash's prints it: only a first -n is an option, -e and -E are text
                i = next((i for i, w in enumerate(words[1:], 1) if not _ECHO_FLAGS.fullmatch(w)), len(words))
                flags = "".join(words[1:i])
                end = "" if "n" in flags else "\n"
                said, stop = _echo_e(" ".join(words[i:]))
                dash, dash_stop = _echo_e(" ".join(words[1 + (words[1:2] == ["-n"]):]))
                raw, decoded = " ".join(words[i:]) + end, said + ("" if stop else end)
                # bash's own reading first (its last -e or -E says), the other last: an append joins its first and
                # last readings, written's ends, to the earlier write's
                bash, other = (decoded, raw) if flags.replace("n", "")[-1:] == "e" else (raw, decoded)
                text = list(dict.fromkeys([bash, dash + ("" if dash_stop or words[1:2] == ["-n"] else "\n"), other]))
            elif words[0] == "printf":
                text = None if (printed := _printf(words[1:])) is None else [printed]
            elif words[0] in ("cat", "tee") and (strings or docs) and not (piped or stdin_redirect or spliced) and \
                    (words[0] == "tee" or all(a.startswith("-") for a in words[1:])):
                text = [s + "\n" for s in strings] + docs   # a heredoc's text once read_heredocs reads it
            elif words[0] == "tee" and piped and not (strings or docs or stdin_redirect):
                text = self.said.get((pid, stage - 1))
        self.said[(pid, stage)] = text
        # crafted: text the line gives, or that a program which may make text writes (not a reader's, nor git's), or a
        # reader's copy of a file the line made (`cat f1 > f2`; a pattern may name one)
        if files or others:
            made = self.ctx["made_files"]
            crafted = text is not None or not words or not (
                words[0] in _READERS or words[0] in _ECHOERS or words[0] == "git") or "*" in made or \
                any(globs) and made or any(base_name(w) in made for w in list(words[1:]) + ins)
            for (name, append), made in [(f, text) for f in files] + [(f, None) for f in others]:
                if not name.startswith(("/dev/", "/proc/")):   # a device keeps nothing to run
                    key = base_name(name)
                    self.ctx["files"].setdefault(key, []).append((made, append, crafted))
                    if crafted:
                        self.ctx["made_files"].add(key)
        for c in cmds:
            c["stdin"] += strings
            c["out"], c["in"], c["stage"] = outs, ins, stage
            if piped and c["argv"][0] == "setcap":   # what `setcap -` reads (_home_readings): None when not exact
                c["setcap_in"] = None if strings or docs or stdin_redirect else self.said.get((pid, stage - 1))
        if len(self.ctx["cmds"]) - first > len(cmds):
            own = {id(c) for c in cmds}   # what its substitutions and subshells run prints into it
            for c in self.ctx["cmds"][first:]:
                if id(c) not in own:
                    c.setdefault("reaches", []).append((pid, stage))
        if (stdin_redirect or strings or docs) and "exec" in words[:1] + [c["argv"][0] for c in cmds]:
            self.ctx["stdin_moved"] = True   # what reads the shell's stdin after it reads that (_reads_only)
            self.ctx["stdin_made"] |= fed
        shell = _stdin_shell(cmds)
        # its script comes from a pipe, a file or inherited stdin; one only a second reading makes (`bash $f` read as
        # `bash`) from a pipe or a file: the script file of an ordinary `bash $f` isn't held; `bash --version` and
        # `--help` print and exit
        if shell and not docs and not strings and shell["argv"][0] in SHELLS and (
                piped or stdin_redirect or shell is _stdin_shell(as_written)) and (
                piped or stdin_redirect or not set(shell["argv"][1:] or ["-"]) <= {"--version", "--help"}):
            shell["opaque"] = True
        # its code holds a value the parser can't name (`sh <<< "echo $(printf …)"`); not at's or batch's, which run it
        # later, outside the call (engine._SCHEDULED)
        if shell and unknown_string and shell["argv"][0] in SHELLS:
            shell["opaque"] = True
        for text in strings if shell else ():
            self.nested(text, shell["via"] + [shell["argv"][0] + " <<<"])
        interp = None if shell else _stdin_interpreter(cmds)
        if interp and not docs and not strings and (piped or stdin_redirect):
            interp["opaque"] = True   # its program comes from a pipe or a file
        for text in strings if interp else ():
            self.program(interp, text, " <<<")
        if words and words[0] in ("cd", "pushd", "popd"):
            self.cwd_changed = True
        self.track_redefinitions(cmds)
        return consumed

    def fill(self, slots, split=False, keyed=False, weighted=False, allow_fold=True):
        """Each way the known variables word() found in the words' `slots` (None: a word with none) may be set at
        once, as the words' texts (None for a word with none): `for f in a b` sets $f to a, then to b. Values alike
        (`for f in a a`) give one list, made once and charged each time. With `split`, a word an unquoted literal
        with a blank splits is the tuple of words bash makes of it (_fields). `keyed`: each as (the values it gives,
        as a frozenset of (name, value), its texts). `weighted`: also includes (total, distinct_all, distinct_tail)
        weights for folded loop equivalence classes."""
        names = sorted({p[0] for s in slots if s for p in s if isinstance(p, tuple)})
        if not names:
            return []
        folded = any(n in self.fold_info for n in names)
        if folded and (not allow_fold or len(names) > 1):
            self._mark_fold_unsafe()
        out, made = [], {}
        if folded and len(names) == 1:
            n0 = names[0]
            for val, (tot, dist, gh, pt) in zip(self.known.get(n0, ()), self.fold_info[n0]):
                values = (val,)
                if values not in made:
                    env = {n0: val}
                    texts = [s and (_fields([(env[p[0]], not p[1]) if isinstance(p, tuple) else (p, False) for p in s])
                                    if split else "".join(env[p[0]] if isinstance(p, tuple) else p for p in s)) for s in slots]
                    made[values] = texts, sum(len(t) if isinstance(t, str) else sum(map(len, t)) for t in texts if t)
                texts, n = made[values]
                out.append((frozenset(((n0, val),)), texts, tot, dist, gh, pt) if weighted else
                           (frozenset(((n0, val),)), texts) if keyed else texts)
                self.charge(n * tot)
            return out
        for values in itertools.product(*(self.known.get(n, ()) for n in names)):
            if values not in made:
                env = dict(zip(names, values))
                texts = [s and (_fields([(env[p[0]], not p[1]) if isinstance(p, tuple) else (p, False) for p in s])
                                if split else "".join(env[p[0]] if isinstance(p, tuple) else p for p in s)) for s in slots]
                made[values] = texts, sum(len(t) if isinstance(t, str) else sum(map(len, t)) for t in texts if t)
            texts, n = made[values]
            out.append((frozenset(zip(names, values)), texts, 1, 1, 0, 0) if weighted else
                       (frozenset(zip(names, values)), texts) if keyed else texts)
            self.charge(n)
        return out

    def set_names(self, assigned=()):
        """The variables the line has set so far (assigned, the current command's `assigned` among them, a loop's, one
        it reads into, the directory a cd moved), or every one once a command that may set any ran (track_values)."""
        if self.ctx["any_set"]:
            return _EVERY
        moved = any(c["argv"][:1] in (["cd"], ["pushd"], ["popd"]) for c in self.ctx["cmds"])
        return {*self.ctx["given"], *(k for k, v in self.known.items() if v), *self.ctx["namerefs"],
                *self.ctx["opaque_values"],
                *self.ctx["unread_values"], *self.ctx["joined_values"], *(n for n, _ in self.ctx["assigned"]),
                *(n for n, _ in assigned), *(("PWD", "OLDPWD") if moved else ())}

    def track_values(self, words, cmds, assigns, loop, sure, raws=(), at=()):
        """Update self.known (__init__) after a simple command: a variable it gives a literal on its own, or with
        `export` (`export D=build`), is known when that surely runs (`sure`) before what follows it (`;`, a newline, `&&`
        or a subshell's end); a for loop's over literal words is known in its body; any other variable it sets is not;
        and after a command that may set any (read, declare, unset, eval, source, trap, alias, printf -v, one whose
        name the parser can't read) none is, for the rest of the line. A known variable keeps the literals it may hold
        (the loop's words; [""]: certainly empty, after `X=` or `unset X`), [] when unknown. `loop`: (for or select,
        the words after it); `assigns`: (name, the literal it gets or None, whether it is appended to: +=); `raws`: the
        words as written (an export's names must be, to set those alone); `at`: its pipeline stage, whose input a loop
        it opens reads."""
        if loop:
            kind, (name, *rest) = loop[0], loop[1] or [None]
            if kind == "for" and rest[:1] != ["in"] and self.known.get("@") and not self.ctx["any_set"]:
                rest = ["in", *self.known["@"]]   # `for x; do` over the literal arguments a script was given
            literal = kind == "for" and rest[:1] == ["in"] and len(rest) > 1 and None not in rest[1:]
            if name == "IFS":
                self.ctx["ifs_values"] += rest[1:] if literal else [None]
            if literal and name:
                self.ctx["given"].setdefault(name, []).extend(rest[1:])
            elif name:   # its literal words, and each literal reading with a blank of a word an expansion joins
                self.ctx["given"].setdefault(name, []).extend(   # (` rm`$Y: bash splits it)
                    [w for w in rest[1:] if w is not None] * (rest[:1] == ["in"]) + loop[5])
            # the body runs again after its later commands: what they may change isn't known in it, nor after it
            self.known = self.stable()
            self.fold_info = {k: v for k, v in self.fold_info.items() if k in self.known}
            if literal and name and not self.ctx["any_set"] and name != "IFS" and not _bash_sets(name):
                vals = rest[1:]
                folded = None
                if self.ctx.get("fold") and len(vals) > 8 and name not in _CODE_VARIABLES and not self.via and \
                        "$_" not in self.s and "${_}" not in self.s and "OPTARG" not in self.s:
                    if self.ctx["fold_unsafe"] or any(
                            c["argv"][0] in ("cd", "pushd", "popd", "ln") for c in self.ctx["cmds"]):
                        self._mark_fold_unsafe()
                    else:
                        before, after = self.s[:loop[7]], self.s[self.i:]
                        mentioned = set()
                        if any(c.isdigit() for c in before):
                            mentioned.update(_FOLD_TOK.findall(before))
                        if any(c.isdigit() for c in after):
                            mentioned.update(_FOLD_TOK.findall(after))
                        folded = _fold_loop_values(vals, mentioned)
                if folded is not None:
                    out_vals, out_weights, mixed = folded
                    self.known[name], self.fold_info[name] = out_vals, out_weights
                    self.ctx["folded"] = True
                    self.ctx["folded_mixed"] |= mixed
                    orig_chars = sum(len(v) * w[0] for v, w in zip(out_vals, out_weights))
                    kept_chars = sum(len(v) for v in out_vals) or 1
                    ratio = max(len(vals) / len(out_vals), orig_chars / kept_chars)
                    if mixed or len({re.sub(r"\x01+", "\x01", v.translate(_DIGIT_MASK)) for v in out_vals}) > 1:
                        ratio = max(ratio, float(max(w[0] for w in out_weights)))
                    if ratio > self.ctx["fold_ratio"]:
                        self.ctx["fold_ratio"] = ratio
                else:
                    self.known[name] = vals   # select sets it to nothing on a reply that picks no item
                    self.fold_info.pop(name, None)
            elif name:   # (None: a name the line builds)
                self.known.pop(name, None)
                self.fold_info.pop(name, None)
            if name in self.ctx["namerefs"] and self.ctx["namerefs"][name] is None:   # each word is its target
                raise ParseError(f"a loop over the nameref {name}, which has no target, is not supported")
            # what it holds: text the line makes (`for x in $(printf …)`, `for y in $x` of such an x); a value the
            # parser can't name (an expansion it can't, the parameters, a reply, a word not read on a line that makes
            # files); else readers' or literals
            parameters = kind == "for" and rest[:1] != ["in"]   # `for x; do`: "$@"
            if not literal and (self.feeding or loop[3] or parameters and "@" in self.ctx["unread_values"]):
                self.ctx["unread_values"].add(name)
            elif not literal and (loop[2] or rest[:1] != ["in"] or kind == "select" or self.ctx["files"]):
                self.ctx["opaque_values"].add(name)
            if not literal and (loop[4] or parameters and "@" in self.ctx["joined_values"]):
                self.ctx["joined_values"].add(name)
            # (None: a word or reply the parser can't read, or a pattern, which may match any file's name: one a
            # file the line or an earlier call made holds, `$(rm -rf ~)`, that bash expands as a prompt)
            for word in (rest[1:] if rest[:1] == ["in"] and not loop[6] else [None]) if name in _CODE_VARIABLES else ():
                self.code_variable(name, word, self.via)
            self.open_block((kind, [name], self.list_start), at)
            return
        # a function's or script's arguments may move or be replaced (set and shift through command or builtin too)
        for a in [words, *(c["argv"] for c in cmds)]:
            if a[:1] == ["shift"] or a[:1] == ["set"] and _sets_positional(a[1:]):
                self.positional(a[1:])
                for name in [k for k in self.known if k.isdigit() or k == "@"]:
                    del self.known[name]
        if words[:1] in (["cd"], ["pushd"], ["popd"]):   # $PWD is the literal it surely goes to (cd alone: ~)
            args = words[1:]
            while args[:1] and args[0].startswith("-") and args[0] != "-" and args.pop(0) != "--":
                pass
            to = args[0] if args else "~" if words[0] == "cd" else "-"
            self.known.pop("PWD", None)
            if words[0] != "popd" and to and to[0] not in "-+" and sure and not re.search(r"[*?[]", to) and \
                    not self.ctx["any_set"]:
                self.known["PWD"] = [to]
                if self.blocks:
                    self.blocks[-1][1].append("PWD")
        if words[:1] == ["export"] and words[1:] and not assigns and sure and all(
                re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\+?=.+", w, re.S) for w in words[1:]):
            assigns = [(n.rstrip("+"), v, n.endswith("+")) for n, v in (w.split("=", 1) for w in words[1:])]
            words = []
            self.ctx["exports"].update(name for name, _, _ in assigns)
        elif words[:1] == ["unset"] and all(re.fullmatch(r"-v|[A-Za-z_][A-Za-z0-9_]*", w) for w in words[1:]):
            assigns, words = [(n, "", False) for n in words[1:] if n != "-v"], []   # each now certainly empty
        elif words[:1] == ["export"] and all(re.fullmatch(r"[A-Za-z_]\w*(?:\+?=.*)?", w, re.S) for w in words[1:]) \
                and len(raws) == len(words) and all(re.match(r"[A-Za-z_]\w*(?:\+?=|$)", r) for r in raws[1:]) \
                and not any(c["opaque"] for c in cmds):
            # an export of names it writes (no option, no name the line builds) sets those alone: each is no longer
            # known (where it may not run: after && or in a block), its literals still read (maybe, variable_names)
            assigns, words = [(re.match(r"\w+", w).group(), None, False) for w in words[1:]], []
            self.ctx["exports"].update(name for name, _, _ in assigns)
        elif any(c["opaque"] or c["argv"][0] in _SETS_ANY and not (
                c["argv"][0] == "wait" and not any(re.match(r"-[A-Za-z]*p", a) for a in c["argv"][1:])) or
                 _sets_with_v(c["argv"]) or _sets_keyword(c["argv"]) for c in cmds):
            self.ctx["any_set"] = True   # (wait sets a variable only with -p)
        then = self.peek() in ("", "\n", ";", ")") or self.at("&&")
        for name, value, plus in assigns:
            old = self.known.pop(name, None)
            if self.fold_info.pop(name, None) is not None and plus:
                self._mark_fold_unsafe()
            # X+=y of an X the line doesn't know may be y alone: not known; X= (or unset X) is known to be empty; one
            # bash sets itself (`_`: the last word of the command before) never is
            if value is None or not (sure and then) or words or self.ctx["any_set"] or name == "IFS" or \
                    plus and not old or _bash_sets(name):
                continue
            self.known[name] = [o + value for o in old] if plus else [value]
            if self.blocks:   # a group's: forgotten at its }, as the group may not run
                self.blocks[-1][1].append(name)

    def track_redefinitions(self, cmds):
        """Record redefinitions and mutations which make command names untrustworthy."""
        copies = {"cat", "tee", "echo", "printf"}
        for cmd in cmds:
            argv = cmd["argv"]
            self.ctx["command_names_mutable"] |= (argv[0] in ("alias", "unalias", "shopt", "enable", "source", ".", "hash") or
                                                  argv[0] in _VARIABLE_SETTING_BUILTINS or
                                                  _sets_with_v(argv) or
                                                  "command_not_found_handle" in argv or
                                                  any(map(_COMMAND_NAME_ASSIGN.match, argv[1:])))
            if argv[0] == "alias":
                self.ctx["redefined"].update(a.split("=", 1)[0] for a in argv[1:] if a.split("=", 1)[0] in copies)
            elif argv[0] == "enable" and "-n" in argv:
                self.ctx["redefined"].update(a for a in argv[1:] if a in copies)
            elif argv[0] in ("source", ".") and len(argv) > 1:
                self.ctx["redefined"].update(copies)

    def program(self, cmd, text, label):
        """An interpreter's program from a heredoc or herestring: scanned as its -c code would be, and a ref."""
        if self.ctx.get("folded"):
            self._mark_fold_unsafe()
        self.ctx["refs"].append(text)
        if cmd["argv"][0] in ("make", "gmake"):
            for line in _recipes(text):
                self.nested(line, cmd["via"] + [cmd["argv"][0] + label])
        else:
            self.scan(_kind(cmd["argv"][0]), text, cmd["pipeline"], cmd["via"] + [cmd["argv"][0] + label], cmd)

    def variable_names(self, name, args, via):
        """The variables a builtin of _NAME_BUILTINS names (or let): bash evaluates a subscript there, so the line's
        values may be (_Parser.word); held: a subscript with an expansion (bash expands it again), a name built from
        text the parser can't read (_Spliced: `read "$N"`, `declare "$N=…"`, whose subscript runs and whose code
        variable may be any; export's and readonly's evaluate no subscript, so theirs are held only where such a
        variable can act: analyse's _made_text), a nameref to one of _CODE_VARIABLES or to a name the line builds, an
        assignment through a nameref declared without a target (the first one sets it), or one of _CODE_VARIABLES
        read, mapfile, getopts, wait or printf sets from what it reads, or given with += (to a value the line doesn't
        give). Bookkept for analyse: the names bash evaluates as arithmetic (let, [[ … -eq … ]], declare -i), and what
        each variable it sets holds (unread_values: text the line makes; opaque_values: a value the parser can't name,
        read or mapped)."""
        declares = name in ("declare", "typeset", "local", "readonly", "export")
        names = _named(name, args)
        if name in ("read", "mapfile", "readarray") and self.feeding and not names:   # (REPLY, MAPFILE)
            self.ctx["unread_values"].update(_read_names([name]))
        self.ctx["arith"] |= bool(names) or name in ("let", "[[")
        nameref = declares and any(re.fullmatch(r"-\w*n\w*", a) for a in args)
        compares = ("-eq", "-ne", "-lt", "-le", "-gt", "-ge")
        if name == "let" or name == "[[" and any(a in compares for a in args) or \
                declares and any(re.fullmatch(r"-\w*i\w*", a) for a in args):
            self.ctx["arith_names"].update(n for a in args for n in _arith_names(a))   # (let x=y evaluates y too)
        # an arithmetic assignment where bash evaluates one (let's expressions, [[ … -eq … ]]'s operands, a subscript
        # below), a nameref or an integer variable (whose later values are arithmetic) sets variables the parser can't
        # follow (arith_sets): this command and the rest of the line are unread (simple)
        operands = args if name == "let" else [o for i, c in enumerate(args) if name == "[[" and c in compares
                                               for o in args[max(i - 1, 0):i] + args[i + 1:i + 2]]
        self.made_arithmetic(self.words_first, " ".join(operands))
        for a in operands:
            self.arith_sets(a)
        if name in ("declare", "typeset", "local") and any(re.fullmatch(r"-\w*[ni]\w*", a) for a in args):
            self.ctx["assigns"] = True
        for word in names:
            if (m := re.match(r"[A-Za-z_][A-Za-z0-9_]*\[", word)) and re.search(r"[$`]", word[m.end():word.rfind("]")]):
                raise ParseError("an expansion in a subscript a builtin evaluates is not supported")
            if m:
                self.arith_sets(word[m.end():word.rfind("]")])
            target, eq, value = word.partition("=")
            if re.search(r"[$`]", target):   # a name the parser can't read: `declare "$N=…"`, `read "$N"`
                if name not in ("export", "readonly"):
                    raise ParseError("a variable name built from text the parser can't read is not supported")
                self.ctx["export_built"] = True
                continue
            plus, target = target.endswith("+"), target.rstrip("+")
            var = target.split("[", 1)[0]
            if nameref and (re.search(r"[$`]", value) or value.split("[", 1)[0] in _CODE_VARIABLES):
                raise ParseError(f"a nameref to {value} is not supported")
            if (var == "IFS" or nameref and value.split("[", 1)[0] == "IFS") and (eq or not declares) and \
                    name not in ("unset", "test", "[", "[["):   # a value IFS gets (None: one the parser can't read)
                literal = declares and eq and not (nameref or plus or re.search(r"[$`]", value))
                self.ctx["ifs_values"].append(value if literal else None)
            if declares and eq and (not re.search(r"[$`]", value) or _GIT_ENV_KEY.fullmatch(var)):
                self.ctx["given"].setdefault(var, []).append(value)
            if nameref:
                self.ctx["namerefs"][var] = value or None
            elif self.ctx["namerefs"].get(var, 1) is None and name not in ("unset", "test", "[", "[["):
                raise ParseError(f"an assignment through the nameref {var}, which has no target, is not supported")
            # given text the line makes: a word holding it, what read or mapfile reads from it (simple's feeding), and
            # what printf -v prints; a value the parser can't name: any other read or mapped, a word holding one
            if isinstance(word, _Spliced) if declares else name == "printf" or \
                    name in ("read", "mapfile", "readarray") and self.feeding:
                self.ctx["unread_values"].add(var)
            elif name in ("read", "mapfile", "readarray") or declares and getattr(word, "unknown", False):
                self.ctx["opaque_values"].add(var)
            if declares and getattr(word, "joined", False):
                self.ctx["joined_values"].add(var)
            if var in _CODE_VARIABLES and (eq if declares else name not in ("unset", "test", "[", "[[", "let")):
                self.code_variable(var, value if eq and var == target and not plus and not re.search(r"[$`]", value)
                                   else None, via)

    def run_file(self, path, via, cmd, direct=False, gives=(), unread=False, kind=None):
        """`cmd` sources or runs the file `path`, giving it the words `gives` (direct: by its path, so its #! names the
        program, _reader): the text the line writes into it (written) is read as that program's code, here and again at
        the line's end (analyse), once a heredoc on the same line is read; a file the line writes with text it doesn't
        give, one no program here reads, or (`unread`: a path an expansion or pattern makes) any file the line writes
        makes `cmd` opaque. `cmd` keeps `gives` as its script_args: a script the line writes may write each word the
        run gives it (engine._effects). `kind`: a file a program reads its commands from (configs)."""
        if self.ctx.get("folded"):
            self._mark_fold_unsafe()
        self.ctx["runs"].append((path, via, cmd, direct, gives, unread, kind, dict(self.known)))
        self.read_file(path, via, cmd, direct, gives, unread, kind)

    def written(self, path):
        """The texts the line may write into the file `path` names (by its name in any case, as macOS's file system
        reads one, and each write to a name the line builds): each write alone, and the writes since each truncation
        joined in order (>> appends); None for one whose text the line doesn't give. A heredoc not read yet is no text
        yet (read_file reads the file again at the line's end).
        lean: a name the line builds, with text it doesn't give, isn't counted for a path from / or ~ (a program run
        by its full path); count it if a crafted one is seen"""
        out, joined = [], None
        for made, append, _ in self.ctx["files"].get(base_name(path), []) + [
                w for w in self.ctx["files"].get("*", []) if w[0] is not None or not path.startswith(("/", "~"))]:
            texts = None if made is None else [t if isinstance(t, str) else None if t.get("unknown") else
                                               t.get("text", "") + "\n" * ("text" in t) for t in made]
            if texts is None or None in texts:
                out.append(None)
                joined = None
                continue
            out += texts
            ends = [texts[0], texts[-1]]
            if append and joined:
                joined = [joined[0] + ends[0], joined[1] + ends[1]]
                self.charge(sum(map(len, joined)))
                out += joined
            else:
                joined = ends
        return out

    def read_file(self, path, via, cmd, direct, gives, unread=False, kind=None):
        # lean: an interpreter's script the line writes with text it doesn't give (`sed … a.py > b.py; python3 b.py`),
        # or names at run time, is trusted as one already on disk, as before; hold it if a crafted one is seen
        shell = direct or _reader("", cmd["argv"][0], False) in SHELLS
        if unread:   # a path the line builds: any file it writes may be the one
            cmd["opaque"] = cmd["opaque"] or shell and bool(self.ctx["files"])
            return
        texts = self.written(path)
        self.charge(len(texts))   # each run reads each write again: many of both on one line spend the budget
        at, inside = tuple(via), via + ["file " + path]
        if kind:   # a config: the commands it gives, read as shell; one whose text the line doesn't give is held
            for text in texts:
                if (key := ("config", path, text, at)) in self.ctx["nested"]:
                    continue
                self.ctx["nested"].add(key)
                if kind == "python" and text is not None:
                    self.scan("python", text, cmd["pipeline"], via + ["config " + path], cmd)
                    continue
                for line in [None] if text is None else _config_lines(kind, text):
                    if line is None:
                        cmd["opaque"] = True
                    else:
                        self.nested(line, via + ["config " + path])
            return
        for text in texts:
            if text is None:
                cmd["opaque"] = cmd["opaque"] or shell
                continue
            cmd["script_args"] = gives
            key = ("file", path, text, at, tuple(gives))   # read once: again, it would define its functions again
            if key in self.ctx["nested"]:
                continue
            self.ctx["nested"].add(key)
            program = _reader(text, cmd["argv"][0], direct)
            if program is None:   # held, and read as Windows reads a #! path with \ (#!C:\x\bash.exe is bash)
                cmd["opaque"] = True
                program = _reader(text, cmd["argv"][0], direct, base_name)
            if program is None:
                continue
            if program in SHELLS:   # (run by its path: its #! names the shell, for nested's grammar)
                self.nested(text, via + [program] + inside[len(via):] if direct else inside, gives)
            elif _kind(program) == "sed":   # sed's -f script
                self.scan("sed", text, cmd["pipeline"], inside, cmd)
            else:   # read as the inline code of its interpreter (python3 -c, node -e), for what it runs and writes
                # lean: code it can't read there (a spawner given a name) isn't held, as before; hold it if one hides
                first, kept = len(self.ctx["cmds"]), {k: type(self.ctx[k])(self.ctx[k]) for k in
                                                      ("unread_values", "arith_names", "code_names", "depth")}
                try:
                    flag = ["eval"] if _kind(program) == "deno" else ["-" + CODE_FLAGS[_kind(program)][0]]
                    self.emit([program, *flag, text, *gives], cmd["pipeline"], inside, [False] * (3 + len(gives)))
                except ParseError:   # (a literal it runs that isn't shell)
                    if self.ctx["work"][0] > MAX_WORK:
                        raise
                for c in self.ctx["cmds"][first:]:
                    c["opaque"] = False
                self.ctx.update(kept)   # (its string literals read as shell are no shell of this line)

    def code_variable(self, name, value, via):
        """One of _CODE_VARIABLES the line sets to `value` (None: one it can't read): its value is read as the code bash
        runs (a prompt's or a file name's substitutions, PROMPT_COMMAND's script). Held: a value the line can't read, a
        file from a stream, a path or alias for a command name; for ENV, which only an interactive shell reads, only on
        a line that runs one (here, or where emit reaches it)."""
        if self.ctx.get("folded"):
            self._mark_fold_unsafe()
        kind = _CODE_VARIABLES[name]
        if value is None or kind is None or kind == "file" and _stream(value):
            if name == "ENV" and not any(c["argv"][0] in SHELLS and _interactive(c["argv"][1:], c["argv"][0])
                                         for c in self.ctx["cmds"]):
                self.ctx["env_unread"] = True
                return
            raise ParseError(f"{name} set to a value the parser can't read is not supported")
        if kind == "script":
            self.nested(value, via + [name])
            return
        self.prompt(value, via + [name], kind == "prompt")
        if kind == "file":   # read once the line is (analyse): a shell it starts later reads a write after this too
            self.ctx["code_files"].setdefault((name, value, tuple(via)), dict(self.known))

    def code_file(self, name, value, via):
        """BASH_ENV's or ENV's file `value`: the code each write the line makes to it gives (code_variable)."""
        texts = self.written(value)
        self.charge(len(texts))   # each one names it again: many of both on one line spend the budget, as read_file's
        for text in texts:
            if text is None:
                raise ParseError(f"{name} naming a file the line writes with text it can't read is not supported")
            self.nested(text, via + [name, "file " + value])

    def prompt(self, value, via, escapes=True):
        """A value bash expands as double-quoted text is, running its substitutions; held: a prompt's \\ escape (\\044 is
        a $), or a character past ASCII, which a locale that can't show it writes as \\uXXXX, an escape again."""
        if self.ctx.get("folded"):
            self._mark_fold_unsafe()
        if escapes and ("\\" in value or not value.isascii()):
            raise ParseError("a prompt with a \\ escape is not supported")
        p = self.parser(value, via)
        p.known = {}
        p.dquote(None)

    def git_words(self, head, value, tail, pid, via, cmd, cmds, argv, unreadable):
        """A git alias's value read as the git command it names, between `head` (git and its options) and the words
        its use gives after it (`tail`); one shlex can't split makes `cmd` opaque."""
        try:
            words = shlex.split(value)
        except ValueError:
            cmd["opaque"] = True
            return
        if words:
            cmds += self.emit([*head, *words, *tail], pid, via + ["git alias"],
                              _carried([*head, *words, *tail], argv, unreadable))

    def screen_x(self, args, argv, unreadable, pid, via, cmd, glob):
        """The commands screen's -X runs, read wherever its options sit (`-X -S s stuff …`): stuff types its text into
        a window's shell, exec and screen run a program, at and eval run screen commands."""
        k, ats = 0, False
        while True:
            k = _screen_options(args, k)[0]
            if args[k:k + 1] != ["at"] or k + 2 >= len(args):
                break
            k, ats = k + 2, True   # at [ident][#|*|%] command …
        via = via + ["screen at"] * ats
        sub, rest = args[k:k + 1], args[k + 1:]
        cmds = []
        if sub == ["stuff"] and rest or sub == ["register"] and rest[1:]:   # (register's text, which paste types)
            for line in re.split(r"[\r\n]", _typed(rest[sub == ["register"]])):
                if line.strip():
                    self.nested(line, via + ["screen " + sub[0]])
        elif sub == ["exec"] and rest:
            prog = rest[1:] if re.fullmatch(r"[.!|:]+", rest[0]) else rest
            cmds += self.emit(prog, pid, via + ["screen exec"], _carried(prog, argv, unreadable), glob)
        elif sub == ["screen"] and rest:   # [-t title …] [n] program
            j = 0
            while j < len(rest) and rest[j].startswith("-") and rest[j] != "-":
                j += 1 + (rest[j] in _SCREEN_VALUED)
            j += j < len(rest) and bool(re.fullmatch(r"\d+|-", rest[j]))
            if rest[j:]:
                cmds += self.emit(rest[j:], pid, via + ["screen screen"], _carried(rest[j:], argv, unreadable), glob)
        elif sub == ["eval"]:
            for a, unread in zip(rest, _carried(rest, argv, unreadable)):
                cmd["opaque"] = cmd["opaque"] or unread
                self.nested("screen -X " + a, via + ["screen eval"])
        elif any(_carried(sub, argv, unreadable)):
            cmd["opaque"] = True
        return cmds

    def tmux(self, args, pid, via, cmds, unreadable):
        """tmux's commands (split at a `;` word): the keys send-keys types into a pane's shell (a key's name read as
        what it types: Space, Enter, C-m …; -l types its words as they are), and the command new-session, new-window,
        split-window or respawn-pane runs (one word: a shell's line)."""
        i = 0
        while i < len(args) and args[i].startswith("-"):   # tmux's own options (-L, -S, -f, -c, -T take a value)
            i += 2 if args[i] in ("-L", "-S", "-f", "-c", "-T") else 1
        groups = [[]]
        for a in args[i:]:
            if a in (";", "\\;"):
                groups.append([])
            else:
                groups[-1].append(a)
        for sub, *rest in filter(None, groups):
            j, literal = 0, False
            while j < len(rest) and rest[j].startswith("-") and len(rest[j]) > 1:
                literal |= sub in ("send-keys", "send") and "l" in rest[j]
                j += 2 if rest[j][-1] in ("tNc" if sub in ("send-keys", "send") else "cefFlnstxyLT") else 1
            if sub in ("send-keys", "send"):
                for line in re.split(r"[\r\n]", "".join(k if literal else _TMUX_KEYS.get(k, k) for k in rest[j:])):
                    if line.strip():
                        self.nested(line, via + ["tmux send-keys"])
            elif sub in ("new-session", "new", "new-window", "neww", "split-window", "splitw", "respawn-pane",
                         "respawnp", "respawn-window", "respawnw") and rest[j:]:
                if len(rest[j:]) == 1:
                    self.nested(rest[j], via + ["tmux " + sub])
                else:
                    cmds += self.emit(rest[j:], pid, via + ["tmux " + sub], _carried(rest[j:], args, unreadable))

    def configs(self, name, args, via, cmd):
        """The files a program reads commands from, where the line writes them (by name: a name it builds isn't one
        here): make's Makefile or -f file, the package.json scripts npm, yarn, pnpm and bun run (install runs its
        lifecycle ones) and their .npmrc, pip install's setup.py (its code), pyproject.toml and setup.cfg (held), git's
        config files and the one GIT_CONFIG_GLOBAL or GIT_CONFIG_SYSTEM names: read as the commands they give, or held
        (read_file). Not inside a config's own commands (`git config …` lines), which read the same files.
        lean: a file the line writes under a name it builds isn't read as a config; read it if a crafted one is seen"""
        if any(v.startswith("config ") for v in via):
            return
        if name in ("make", "gmake"):
            files = dict.fromkeys([f for f in _program_files(args) if not _stream_name(f)] or ["GNUmakefile", "makefile"],
                                  "make")
        elif name in ("npm", "yarn", "pnpm", "bun"):
            files = {".npmrc": "npmrc", ".yarnrc": "npmrc", ".yarnrc.yml": "npmrc",
                     **({} if "--ignore-scripts" in args else {"package.json": "scripts"})}
        elif name == "git":
            files = dict.fromkeys(["config", ".gitconfig", "gitconfig", *self.ctx["given"].get("GIT_CONFIG_GLOBAL", ()),
                                   *self.ctx["given"].get("GIT_CONFIG_SYSTEM", ())], "git")
        elif "install" in args:
            files = {"setup.py": "python", "pyproject.toml": None, "setup.cfg": None}
        else:
            return
        for path, kind in files.items():
            if path and base_name(path) in self.ctx["files"]:
                if kind is None:
                    cmd["opaque"] = True
                else:
                    self.run_file(path, via + [name], cmd, kind=kind)

    def emit(self, argv, pid, via, unreadable, glob=False):
        """`unreadable[i]`: argv[i] is not a literal name (an unquoted glob or brace, or an expansion; only words of
        the line itself have one)."""
        cmds, repl, windows = [], None, []
        while argv:
            if len(via) > MAX_DEPTH:
                raise ParseError("nested too deeply")
            name, args = _lower_name(argv[0].rsplit("/", 1)[-1] or argv[0]), argv[1:]
            if name == "gh" and args[:1] and args[0].startswith("-"):   # options before its command, as cobra reads them
                order = _gh_order(args)
                argv, unreadable = [argv[0]] + [args[i] for i in order], [unreadable[0]] + [unreadable[i + 1]
                                                                                           for i in order]
                args = argv[1:]
            if _function_variable(argv[0]):   # a word bash can't assign, which a program it runs may import, as env's
                raise ParseError("a function given through the environment is not supported")
            # xargs -I{} inserting its input into a script or a command name: what runs comes from stdin
            tainted = repl is not None and bool(repl in argv[0] or (
                (name in SHELLS or _kind(name)) and any(repl in a for a in args)))
            cmd = {"argv": [name] + args, "word": argv[0], "via": via, "pipeline": pid, "glob": glob,
                   "opaque": unreadable[0] or tainted, "stdin": [], "moved": self.inherit or bool(self.blocks),
                   "replace": repl}   # (the string an xargs -I, -i or --replace puts its input in place of)
            self.ctx["cmds"].append(cmd)
            # (the word as written there: a variable's value or an escaped name is not where its word is)
            self.ctx["programs"].append((cmd, getattr(argv[0], "at", None) if getattr(argv[0], "inner", None) else None,
                                         self.within))
            cmds.append(cmd)
            self.charge(COMMAND_COST)
            if name in ("curl", "wget"):   # each file a download writes holds text the line doesn't give, as `curl > f`
                for key in map(base_name, download_writes(cmd["argv"])[0]):   # (one it can't name: analyse holds it)
                    self.ctx["files"].setdefault(key, []).append((None, False, True))
                    self.ctx["made_files"].add(key)
            if "\\" in argv[0] and not unreadable[0]:   # and as Windows runs a path with \ (C:\x\bash is C:/x/bash)
                windows += self.emit([argv[0].replace("\\", "/"), *argv[1:]], pid, via, unreadable, glob)
            for c, k in uv_commands(args) if name == "uv" else ():   # and as its command alone (uv_commands)
                self.charge(len(args) - k + 2)
                other = [argv[0], args[c], *args[k:]]
                if (key := (pid, name, tuple(other))) not in self.unwrapped:
                    self.unwrapped.add(key)
                    cmds += self.emit(other, pid, via, [unreadable[0], unreadable[c + 1], *unreadable[k + 1:]], glob)
            for bin_name, rest in package_bins(name, args, argv[0]):   # and as the CLI's own command (package_bins)
                self.charge(len(rest) + 1)
                other = [bin_name, *rest]
                if (key := (pid, name, tuple(other))) not in self.unwrapped:
                    self.unwrapped.add(key)
                    cmds += self.emit(other, pid, via, [unreadable[0], *unreadable[len(argv) - len(rest):]], glob)
            if not unreadable[0] and "/" in argv[0]:   # a file run by its path
                self.run_file(argv[0], via, cmd, True, args)
            if not unreadable[0] and argv[0] in self.ctx["functions"]:   # and as the program of that name, if it isn't
                self.call(argv[0], args, via, cmd)
            if not unreadable[0] and argv[0] in self.ctx["aliases"] and "alias " + argv[0] not in via:
                self.ctx["alias_used"].add(argv[0])
                for value in self.ctx["aliases"][argv[0]]:   # bash reads an alias's text in its name's place
                    # one ending in a blank: bash reads the next word as an alias too (`alias e='echo '; e b`)
                    if value[-1:] in (" ", "\t") and args[:1] and args[0] in self.ctx["aliases"]:
                        raise ParseError("an alias ending in a blank before another alias is not supported")
                    self.nested(" ".join([value, *map(shlex.quote, args)]), via + ["alias " + argv[0]])
            if name in _NAME_BUILTINS or name == "let":
                self.variable_names(name, args, via)
            if name in ("export", "declare", "typeset", "readonly") and any(re.fullmatch(r"-\w*f\w*", a) for a in args):
                self.ctx["exported"].update(a for a in args if not a.startswith(("-", "+")))   # export -f: any child
            if name in ("export", "declare", "typeset", "readonly", "local", "env"):   # git config set in the environment
                for a in args:
                    if (alias := _git_env_alias(a)) is not None:
                        self.nested(alias, via + ["git alias"])
                    if name == "env" and (m := re.match(r"(GIT_(?:CONFIG_\w+|ALLOW_PROTOCOL))=", a)):
                        self.ctx["given"].setdefault(m.group(1), []).append(a[m.end():])
            if name in ("make", "gmake", "npm", "yarn", "pnpm", "bun", "git") or _PIP.fullmatch(name) or \
                    _kind(name) == "python" and args[:2] == ["-m", "pip"]:
                self.configs(name, args, via, cmd)
            if name in ("infisical", "doppler") and args[:1] == ["run"] or name == "nodemon":
                for _, words in _runs_of(name, args):   # the line --command or --exec runs in a shell
                    self.nested(self.code(cmd, words), via + [name + " sh -c"])
            if name in DASH_C:
                if _dash_c(args) is None:
                    cmd["opaque"] = True   # an interactive shell: it runs whatever its stdin holds
                else:
                    self.nested(self.code(cmd, [_dash_c(args)]), via + [name + " -c"])
            elif name == "sg":
                self.nested(self.code(cmd, [a for a in args[1:] if a != "-c"]), via + ["sg -c"])
            elif name in ("gdb", "cgdb", "lldb", "bwrap") or name == "ip" and args[:2] == ["netns", "exec"]:
                for kind, words in _runs_of(name, args):   # the command each runs (gdb's run ARGS it can't split: code)
                    self.charge(len(words))
                    if kind == "code":
                        self.nested(self.code(cmd, words), via + [name + " sh -c"])
                    else:
                        cmds += self.emit(words, pid, via + [name], _carried(words, argv, unreadable), glob)
            elif name == "watch":
                i = 0
                while i < len(args) and args[i].startswith("-"):
                    i += 2 if args[i] in ("-n", "--interval") else 1
                self.nested(self.code(cmd, args[i:]), via + ["watch sh -c"])
            elif name == "parallel":
                i = 0
                while i < len(args) and args[i].startswith("-"):
                    i += 2 if args[i] in PARALLEL_OPTS else 1
                words = next((args[i:j] for j in range(i, len(args)) if args[j] in (":::", "::::", ":::+", "::::+")),
                             args[i:])
                if words:
                    self.nested(self.code(cmd, words), via + ["parallel sh -c"])
                else:
                    cmd["opaque"] = True   # it reads the commands from stdin
            elif name == "env" and (split := _split_string(args)) is not None:   # env reads the words again
                argv, via, unreadable = ["env", *split], via + ["env -S"], _carried(["env", *split], argv, unreadable)
                self.charge(len(argv))
                continue
            elif name in ("npx", "npm") and (script := _npm_call(name, args)) is not None:
                self.nested(self.code(cmd, [script]), via + [name + " -c"])
            elif name == "bun" and (scripts := bun_exec(args)):   # Bun Shell runs its text as sh does
                for script in scripts:
                    self.nested(self.code(cmd, [script]), via + ["bun exec"])
            elif name in ("hub", "ntl"):   # git's wrapper, and the Netlify CLI's own short name: their words are git's, netlify's
                argv, via, unreadable = ["git" if name == "hub" else "netlify", *args], via + [name], unreadable
                continue
            elif name in ("pass", "gopass") and args[:1] == ["git"]:   # git in the password store, with every word after
                k = 1
                if name == "gopass":   # but gopass's own --store and a `--` first
                    k += 2 if args[1:2] == ["--store"] else len(args) > 1 and args[1].startswith("--store=")
                    k += args[k:k + 1] == ["--"]
                argv, via, unreadable = ["git", *args[k:]], via + [f"{name} git"], unreadable[k:]
                continue
            elif (at := _kubectl_at(name, args)) is not None:   # a Kubernetes distribution's kubectl: its words are kubectl's
                argv, via, unreadable = ["kubectl", *args[at:]], via + [name], unreadable[at:]
                self.charge(len(argv))
                continue
            elif name in ("deno", "bun") and (node := _as_node(name, args)) is not None:   # their code: node's
                for k in runner_at("bun", args) if name == "bun" else ():   # and bunx's run, its options its own
                    for other in _unwrap("bun", args[k:]):   # (`bun x -p pkg cmd`: -p is bunx's --package)
                        if (key := (pid, name, tuple(other))) not in self.unwrapped:
                            self.unwrapped.add(key)
                            self.charge(len(other))
                            cmds += self.emit(other, pid, via + [name], unreadable[len(argv) - len(other):], glob)
                argv, via, unreadable = ["node", *node], via + [name], _carried(["node", *node], argv, unreadable)
                self.charge(len(argv))
                continue
            elif name == "uv" and args[:2] in (["tool", "run"], ["tool", "uvx"]):   # uvx's long forms
                argv, via, unreadable = ["uvx"] + args[2:], via + ["uv tool run"], unreadable[2:]
                self.charge(len(argv))
                continue
            # (a runner at a version npx or corepack names, pnpm@9, is that runner; its subcommand comes after its own
            # options, `pnpm -r exec`, `yarn workspaces foreach -A exec`, each place it may be read in turn)
            elif name in WRAPPERS and not (name == "screen" and _screen_options(args)[1]) or (
                    runner := name.partition("@")[0]) in RUNNERS and (at := runner_at(runner, args)):
                if name == "runuser" and _dash_c(args) is not None:
                    self.nested(self.code(cmd, [_dash_c(args)]), via + ["runuser -c"])
                if name not in WRAPPERS:
                    self.charge(at[-1])
                more = _unwrap(name, args) if name in WRAPPERS else \
                    itertools.chain.from_iterable(_unwrap(runner, args[k:]) for k in at)
                inner = next(more)
                for other in more:   # what it may run where an option it doesn't know takes a value, each read once
                    if (key := (pid, name, tuple(other))) not in self.unwrapped:
                        self.unwrapped.add(key)
                        self.charge(len(other))   # as each wrapper level copies the words after it
                        cmds += self.emit(other, pid, via + [name], unreadable[len(argv) - len(other):], glob)
                for a in args[:len(args) - len(inner)]:   # env PS4=… bash -x: the environment it gives the command
                    target, eq, value = a.partition("=")
                    if eq and re.search(r"[$`]", target):   # a name the parser can't read may be any (`env "$N=…"`)
                        raise ParseError("a variable name built from text the parser can't read is not supported")
                    if _function_variable(a):   # bash imports BASH_FUNC_x%%='() { …; }' as function x of its shell
                        raise ParseError("a function given through the environment is not supported")
                    if eq and (var := target.split("[", 1)[0]) in _CODE_VARIABLES:
                        self.code_variable(var, value if var == target and not re.search(r"[$`]", value) else None, via)
                # an expansion in an assignment env reads may split into a word with no `=`, which env runs before the
                # rest (`X=${X::0}" cmd"; env =$X a` runs cmd): one of a variable the line gave from expansions whose
                # value it doesn't know there (`${X::0}`, `${Y/a/b}`, an unknown variable's), or with an operator it
                # reads as written (`${X#}`, `${X%/}`, `${X:1}`, `${!X}`), may be any command
                # lean: one the environment or a substitution gives (`env HOME=$HOME/x`, `H=$(mktemp -d); env HOME=$H`,
                # `S=$PWD; env HOME=$S/h`: 27 calls of the real week's replay) isn't held, nor one a later assignment or
                # a loop gives; a quoted one, which doesn't split, is held too
                if name == "env":
                    # (clean: no literal the line gives it has a blank, and each value it gives it is a substitution's
                    # or plain expansions of the environment's variables, of known ones or of clean ones, without a
                    # blank; any other given an expansion is made)
                    known, clean = {n for n, v in self.known.items() if v}, set()
                    values = collections.defaultdict(list)
                    for n, w in self.ctx["assigned"]:
                        values[n].append(w.split("=", 1)[1])
                    lined = set(values) | {n for n, v in self.ctx["given"].items() if v}
                    while more := {n for n, vs in values.items() if n not in clean and not any(
                            _BLANK.search(g) for g in self.ctx["given"].get(n, ())) and all(
                            _SUBSTITUTION.search(v) or not _BLANK.search(v) and not re.search(r"\$\{(?![A-Za-z_]\w*\})", v)
                            and not (set(_VARIABLE_NAME.findall(v)) - known - clean) & lined for v in vs)}:
                        clean |= more
                    made = {n for n, w in self.ctx["assigned"] if n not in known | clean and not _SUBSTITUTION.search(w)
                            and ("$" in w or n in self.ctx.get("expanded_assigned", ()))}
                    if any(unreadable[k] and "=" in a and not a.startswith("-") and (made.intersection(
                            _VARIABLE_NAME.findall(a.split("=", 1)[1])) or _UNREAD_OPERATOR.search(a))
                           for k, a in enumerate(args[:len(args) - len(inner)], 1)):
                        cmd["opaque"] = True
                if name == "flock" and inner[:1] in (["-c"], ["--command"]):
                    self.nested(self.code(cmd, inner[1:2]), via + ["flock -c"])
                    break
                if name in ("xargs", "gxargs"):
                    repl = _xargs_replace(args[:len(args) - len(inner)])
                argv, via, unreadable = inner, via + [name], unreadable[len(argv) - len(inner):]
                self.charge(len(argv))   # each wrapper level copies the words after it
                continue
            elif name in SHELLS:
                if self.ctx.get("env_unread") and _interactive(args, name):
                    raise ParseError("ENV set to a value the parser can't read is not supported")
                for k, a in enumerate(args[:-1]):   # the file an interactive shell sources first
                    if a in ("--rcfile", "--init-file") and not any(b == "--" for b in args[:k]):
                        self.run_file(args[k + 1], via + [name], cmd, unread=unreadable[k + 2])
                mode, script = _shell_mode(args, name)
                if mode == "c":
                    given = args[args.index(script) + 1:] if script in args else []
                    self.positional(given if script in args else args)
                    self.nested(self.code(cmd, [script]), via + [name + " -c"], given[1:], given[:1])
                elif mode is None:
                    k = args.index(script)
                    self.run_file(script, via + [name], cmd, gives=args[k + 1:], unread=unreadable[k + 1])
            elif name in FOREIGN_SHELLS:
                cmd["opaque"] = cmd["opaque"] or _foreign_runs_text(name, args)
                if words := _powershell_command(name, args):   # (held as unread still: also read as bash reads it,
                    self.nested(self.code(cmd, words), via + [name])   # as the PowerShell tool's line is)
            elif name in ("source", ".") and (script := args[1:] if args[:1] == ["--"] else args)[:1]:
                if _stream(script[0]):
                    cmd["opaque"] = True
                else:
                    self.run_file(script[0], via + [name], cmd, gives=script[1:],
                                  unread=unreadable[len(argv) - len(script)])
            elif name == "eval":   # it drops a leading --
                self.nested(self.code(cmd, args[1:] if args[:1] == ["--"] else args), via + ["eval"])
            elif name == "fc" or name == "history" and any(re.fullmatch(r"-\w*[srn]\w*", a) for a in args):
                cmd["opaque"] = True   # fc runs history or an editor it names; history -s, -r, -n put commands in it
            elif name == "history" and any(re.fullmatch(r"-\w*[wa]\w*", a) for a in args):
                for a in (a for a in args if not a.startswith("-")):   # it writes the history into the file
                    self.ctx["files"].setdefault(base_name(a), []).append((None, False, True))
                    self.ctx["made_files"].add(base_name(a))
            elif name == "compgen":   # -C runs a command, -W's words are expanded again, -F calls a function
                for k, a in enumerate(args):
                    if m := re.fullmatch(r"-[A-Za-z]*?([CWF])(.*)", a, re.S):
                        if m.group(1) == "F":
                            raise ParseError("compgen -F (a function it calls) is not supported")
                        value = m.group(2) or (args[k + 1] if k + 1 < len(args) else "")
                        self.nested(self.code(cmd, [value if m.group(1) == "C" else ": " + value]),
                                    via + ["compgen -" + m.group(1)])
            elif name == "alias":
                options = True   # its options end at the first word that isn't one, after --, or at a lone - (a word)
                for a in args:
                    if options and a.startswith("-") and a != "-":
                        if re.search(r"[$`]", a):   # it may split into a lone - and an alias (`-${IFS}-x=…`)
                            raise ParseError("an alias word the line builds is not supported")
                        options = a != "--"
                        continue
                    options, (alias, eq, value) = False, a.partition("=")
                    if not eq and re.search(r"[$`]", a) or isinstance(a, _Spliced):
                        raise ParseError("an alias word the line builds is not supported")
                    if not eq:
                        continue
                    if not alias or re.search(r"[$`*?[\]{}\s'\"\\/]", alias) or alias in _RESERVED:
                        raise ParseError("an alias whose name the line builds, or a reserved word's, is not supported")
                    # its text runs into the rest of the line where it is used: a heredoc (bash reads its body from
                    # after the use), a comment (the rest of the line is gone: its heredoc's body runs) or a trailing \
                    if re.search(r"<<(?!<)|(?:^|[\s;&|()])#|\\\Z", value):
                        raise ParseError("an alias whose text changes how the rest of its line reads is not supported")
                    values = self.ctx["aliases"].setdefault(alias, [])
                    if value not in values:
                        values.append(value)
            elif name == "hash" and any(re.search(r"[$`]", a) or re.match(r"-\w*p", a) for a in args):
                raise ParseError("hash -p (a path for a command name) is not supported")
            elif name == "git":
                # a shell alias runs its command as sh -c does: set for this run (`git -c alias.x='!cmd' x`) or saved
                # for a later one (`git config alias.x '!cmd'`); one from a variable or an included file isn't read
                if any(_CONFIG_ENV.match(a) or j and args[j - 1] == "-c" and _INCLUDE.match(a)
                       for j, a in enumerate(args)):
                    raise ParseError("git config from a variable or an included file is not read")
                # and so do the other keys whose value git runs (core.pager, core.fsmonitor, credential.helper …), as
                # `-c KEY=VALUE` or `git config KEY VALUE`; a subcommand's option that takes a command (rebase -x),
                # bisect run's words and submodule foreach's script: each read as the code it is, held where it can't be
                sub = _git_sub(args)
                if any(re.match(r"(?i)--config-env=", a) and _GIT_RUNS.match(a[13:]) or
                       j and args[j - 1] == "--config-env" and _GIT_RUNS.match(a) for j, a in enumerate(args)):
                    cmd["opaque"] = True   # a command git runs from a variable the parser can't read
                for j, a in enumerate(args):
                    m = _GIT_RUNS.fullmatch(a)
                    if not m or m.group(2) is None and (sub is None or args[sub] != "config" or j + 1 >= len(args)):
                        continue
                    value = (m.group(2) if m.group(2) is not None else args[j + 1]).lstrip()
                    alias = m.group(1).lower().startswith("alias.")
                    if not alias or value.startswith("!"):
                        self.code(cmd, args[j:j + 1 + (m.group(2) is None)])
                        self.nested(value[1:] if value.startswith("!") else value, via + ["git alias" if alias else "git config"])
                # an alias to a git command is that command, read in its use's place with the use's words after it:
                # given for this run (`git -c alias.p='push -f' p`) or saved (`git config alias.p 'push -f'`, then `git
                # p`); a saved one is also read as if it ran (a later call may use it). A config that makes a push
                # force is a forced push: a mirror remote (remote.<name>.mirror, `git remote add --mirror`) or a +
                # push refspec, for this run's push or saved for any later one
                # (with the -c pairs the environment gives: GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n>)
                saved, here = self.ctx.setdefault("git_aliases", {}), {}
                env = [] if via[-1:] == ["git config"] else _git_config_env(self.ctx["given"])   # (once)
                cargs, csub = env + args, None if sub is None else sub + len(env)
                for j, a in enumerate(cargs):
                    m = _GIT_CONFIG_KEY.fullmatch(a)
                    if not m:
                        continue
                    given = j and cargs[j - 1] == "-c" and (csub is None or j < csub)
                    key, written = (m.group(1), m.group(3)) if m.group(1) else (m.group(4), m.group(5))
                    if written is not None:
                        value = written if given else None
                    elif given:
                        value = "true"   # a bare key is true
                    else:
                        value = cargs[j + 1] if csub is not None and cargs[csub] == "config" and csub < j < len(cargs) - 1 \
                            else None
                    if value is None:
                        continue
                    key = key.lower()
                    if key == "alias" and not value.lstrip().startswith("!"):
                        (here if given else saved)[m.group(2).lower()] = value
                        if not given:
                            self.git_words(["git", *[a for a in args[:sub] if a]], value, [], pid, via, cmd, cmds, argv,
                                           unreadable)
                    elif key == "mirror" and value.strip().lower() not in ("false", "no", "off", "0", "") or \
                            key == "push" and value.lstrip().startswith("+"):
                        force = "--mirror" if key == "mirror" else value.strip()
                        if not given:
                            cmds += self.emit(["git", "push", force], pid, via + ["git config"], [False] * 3)
                        elif csub is not None and cargs[csub] == "push":   # (without the -c pair: read once)
                            head = [a for k, a in enumerate(cargs[:csub]) if k not in (j - 1, j) and k >= len(env)]
                            words = ["git", *head, cargs[csub], force, *cargs[csub + 1:]]
                            cmds += self.emit(words, pid, via + ["git config"], _carried(words, argv, unreadable), glob)
                    elif key == "push" and given and j < len(env) and csub is not None and cargs[csub] == "push":
                        # a push mapping the environment gives picks the push's target, as its -c pair does
                        words = ["git", cargs[j - 1], cargs[j], *args]
                        cmds += self.emit(words, pid, via + ["git config"], _carried(words, argv, unreadable), glob)
                # a URL of git's ext:: transport runs its command (git's % escapes decoded), read as those words; where
                # a config or the environment allows the transport, a word the line builds may be one: held
                allows = any(re.fullmatch(r"(?is)protocol\.(?:ext\.)?allow=(?:always|user)", a) for a in cargs) or any(
                    "ext" in v for v in self.ctx["given"].get("GIT_ALLOW_PROTOCOL", ()))
                for k, a in enumerate(args):
                    if (at := a.lower().find("ext::")) >= 0:
                        if words := _ext_words(a[at + 5:]):
                            cmds += self.emit(words, pid, via + ["git ext::"], [False] * len(words))
                    elif allows and k + 1 < len(unreadable) and unreadable[k + 1]:
                        cmd["opaque"] = True
                if sub is not None and args[sub] == "remote" and args[sub + 1:sub + 2] == ["add"] and any(
                        a in ("--mirror", "--mirror=push") for a in args[sub + 2:]):
                    cmds += self.emit(["git", "push", "--mirror"], pid, via + ["git config"], [False] * 3)
                if sub is not None and (value := {**saved, **here}.get(args[sub].lower())) is not None:
                    self.git_words(["git", *args[:sub]], value, args[sub + 1:], pid, via, cmd, cmds, argv, unreadable)
                opts = _GIT_CODE_OPTS.get(args[sub], ()) if sub is not None else ()
                for j in range(sub + 1 if opts else len(args), len(args)):
                    a, nxt = args[j], args[j + 1:j + 2]
                    for o in opts:
                        if o != "-O" and nxt and (a == o or len(o) == 2 and re.fullmatch(rf"-[A-Za-z]*{o[1]}", a)):
                            self.nested(self.code(cmd, nxt), via + [f"git {args[sub]} {o}"])
                        elif a.startswith(o + "=" if o[1] == "-" else o) and len(a) > len(o) + (o[1] == "-"):
                            self.nested(self.code(cmd, [a[len(o) + (o[1] == "-"):]]), via + [f"git {args[sub]} {o}"])
                if sub is not None and args[sub] == "bisect" and args[sub + 1:sub + 2] == ["run"] and args[sub + 2:]:
                    cmds += self.emit(args[sub + 2:], pid, via + ["git bisect run"], unreadable[sub + 3:], glob)   # (git quotes each word for sh)
                elif sub is not None and args[sub] == "submodule" and "foreach" in args[sub + 1:]:
                    rest = args[args.index("foreach", sub + 1) + 1:]
                    while rest[:1] in (["--recursive"], ["--quiet"], ["-q"]):
                        rest = rest[1:]
                    if rest:   # one word is sh -c's script; more, a command line it runs
                        self.nested(self.code(cmd, rest), via + ["git submodule foreach"])
            elif name == "tmux":
                self.tmux(args, pid, via, cmds, unreadable[1:])
            elif name == "screen" and _screen_options(args)[1]:
                cmds += self.screen_x(args, argv, unreadable, pid, via, cmd, glob)
            elif (ops := _removes(name, args, all(v == "$()" for v in via), self.s)) is not None and not (name in ("rm", "rmdir") and name in via):   # (an rm it emitted)
                # rimraf, and PowerShell's Remove-Item (ri, del, erase, rd) with -Recurse, delete each path they are
                # given, folders whole: read as the rm -r they are (TK-D004 reads a home or root among them)
                rm = ["rm", "-r", *ops]
                flags = _carried(rm, argv, unreadable)
                if name in _PS_REMOVES or name in ("rm", "rmdir"):   # (PowerShell resolves a path's . and .. parts, as rm doesn't)
                    kept, rm = flags[:2], rm[:2]
                    for p, unread in zip(ops, flags[2:]):
                        rm += (resolved := _resolved(p))
                        kept += [unread] * len(resolved)
                    flags = kept
                cmds += self.emit(rm, pid, via + [name], flags, glob)
            elif name in ("docker", "podman", "docker-compose", "podman-compose") and _runs_container(name, args):
                # a mount of a home or root, then a delete of its mount point in the container: a delete of that home
                mounts = {}
                for k, a in enumerate(args):
                    v = args[k + 1] if a in ("-v", "--volume") and k + 1 < len(args) else a[9:] if \
                        a.startswith("--volume=") else a[2:] if a.startswith("-v") and len(a) > 2 else None
                    if a == "--mount" and k + 1 < len(args) or a.startswith("--mount="):
                        f = dict(x.partition("=")[::2] for x in (args[k + 1] if a == "--mount" else a[8:]).split(","))
                        v = f.get("source", f.get("src", "")) + ":" + f.get("target", f.get("destination", f.get("dst", "")))
                    if v and ":" in v and (src := v.split(":")[0]) and _HOME_OR_ROOT.fullmatch(src):
                        mounts[v.split(":")[1].rstrip("/") or "/"] = src
                # (what it runs there is read with each mount point as the host's path: an rm, a find, or a shell's
                # script, which names the point as a word of its own); an rm anywhere, another program only as the
                # image's command: not an option's value (the first sixteen)
                others = 0
                marked = [_mounted(w, mounts) for w in args] if mounts else []
                for k, a in enumerate(args):
                    if mounts and base_name(a) in _CONTAINER_DELETES:
                        if base_name(a) != "rm":
                            if k and args[k - 1].startswith("-") or others >= 16:
                                continue
                            others += 1
                        read = marked[k + 1:]
                        words = [a, *(w for w, _ in read)]
                        # (one at or under a mount point, also where it names the host's path itself: -v $HOME:$HOME)
                        if any(hit for _, hit in read):
                            self.charge(len(words))   # (each deleter word copies the words after it)
                            cmds += self.emit(words, pid, via + [name + " mount"], _carried(words, argv, unreadable), glob)
            elif name in ("fd", "fdfind") and (k := next((j for j, a in enumerate(args) if a in (
                    "-x", "--exec", "-X", "--exec-batch")), None)) is not None and args[k + 1:]:
                # what it runs on each file found; an rm -r of all it finds under a home or root (no filter but a
                # match-all pattern) is that rm of the folders it searches
                run = args[k + 1:args.index(";", k) if ";" in args[k:] else len(args)]
                cmds += self.emit(run, pid, via + ["fd -x"], _carried(run, argv, unreadable), glob)
                ops = [a for a in args[:k] if not a.startswith("-")]
                if run[:1] == ["rm"] and len(ops) > 1 and ops[0] in (".", "", "^") and all(
                        a in ("-H", "--hidden", "-I", "--no-ignore", "-u", "-uu", "-a", "--absolute-path") or
                        not a.startswith("-") for a in args[:k]):
                    cmds += self.emit([*run, *ops[1:]], pid, via + ["fd -x rm"], _carried([*run, *ops[1:]], argv, unreadable), glob)
            elif name == "gh" and args[:2] == ["repo", "sync"] and any(a in ("--force", "-f") for a in args):
                cmds += self.emit(["git", "push", "--force"], pid, via + ["gh repo sync"], [False] * 3)   # a hard reset of the branch
            elif name in ("gh", "curl", "wget", "http", "https", "xh", "xhs") and (how := _ref_update(name, args)):
                if how == "force":
                    cmds += self.emit(["git", "push", "--force"], pid, via + [name + " api"], [False] * 3)
                else:   # held: a body the parser can't read may force
                    cmd["opaque"], cmd["unread"] = True, "body"
            elif name == "trap" and len(args) > 1 and not re.fullmatch(r"-[lpP]*", args[0]):
                # its action runs on a signal or at exit (`trap 'rm -rf "$d"' EXIT`); `-` or a lone condition resets
                self.nested(self.code(cmd, args[1:2] if args[0] == "--" else args[:1]), via + ["trap"])
            elif name == "trap" and len(args) == 1 and re.search(r"[$`]", args[0]):
                cmd["opaque"] = True   # a word bash may split into an action and its conditions
            elif name in ("ssh", "scp", "sftp"):
                for value in _ssh_option_commands(args):   # run on this machine, through a shell
                    self.nested(self.code(cmd, [value]), via + [name + " -o"])
                if name == "ssh":
                    self.code(cmd, args)
                    self.nested(self.join_words(_ssh_words(args)), via + ["ssh"])
            elif name == "rsync":
                for value in _rsync_shells(args):
                    self.nested(self.code(cmd, [value]), via + ["rsync -e"])
            elif name == "nix" and args[:1] in (["develop"], ["shell"]):   # -c/--command: the command it runs
                k = next((j for j, a in enumerate(args) if a in ("-c", "--command")), None)
                if k is not None and args[k + 1:]:
                    cmds += self.emit(args[k + 1:], pid, via + ["nix " + args[0]], unreadable[k + 2:], glob)
            elif name == "coverage" and args[:1] == ["run"]:   # python's own argv: a script, or -m and a module
                k = 1
                while k < len(args) and args[k].startswith("-") and args[k] not in ("-m", "--"):
                    k += 2 if args[k] in _COVERAGE_VALUE_OPTS else 1
                k += args[k:k + 1] == ["--"]
                if args[k:]:
                    cmds += self.emit(["python", *args[k:]], pid, via + ["coverage run"], [False, *unreadable[k + 1:]], glob)
            elif name == "nix-shell":   # --run and --command take a script, as sh -c does
                for i in range(len(args) - 1):
                    if args[i] in ("--run", "--command"):
                        self.nested(self.code(cmd, args[i + 1:i + 2]), via + ["nix-shell --run"])
            elif name == "find":
                for inner in _find_execs(args):
                    self.emit(inner, pid, via + ["find -exec"], _carried(inner, argv, unreadable), glob)
                    # rm -r on what it finds empties its starting points as -delete does: read so too, with the tests
                    # before the -exec (TK-D004 reads which pick every file)
                    if inner[:1] == ["rm"] and "{}" in inner and any(
                            re.fullmatch(r"-\w*[rR]\w*|--recursive", a) for a in inner[1:]):
                        k = next(j for j, a in enumerate(args) if a in ("-exec", "-execdir", "-ok", "-okdir"))
                        cmds += self.emit(["find", *args[:k], "-delete"], pid, via + ["find -exec rm"],
                                          [unreadable[0], *unreadable[1:k + 1], False], glob)
            elif _kind(name):
                if _kind(name) == "python" and (found := _python_module(args)) and found[0] is not None:
                    for _, after in _module_steps(*found):   # a module word the line builds may name Tracekit's CLI: held
                        cmd["opaque"] = cmd["opaque"] or unreadable[len(args) - len(after)]
                if _kind(name) == "python" and (run := _python_runs(args) or _python_tool(args)) is not None:
                    cmds += self.emit(run, pid, via + [name], [False, *unreadable[len(argv) - len(run) + 1:]], glob)   # Tracekit's CLI or a tool's, read as that command
                # code its other options load: perl's -M (`use X;…`), a module node imports or requires and ruby
                # requires (a data: URL's code, a file the line writes), python's -X presite (held), each read as code
                for what, value in _loaded(_kind(name), args):
                    if what == "code":
                        self.scan(_kind(name), value, pid, via + [name + " -M"], cmd)
                    elif value.startswith("data:"):
                        self.scan(_kind(name), _data_url(value), pid, via + [name + " import"], cmd)
                    elif what == "held" or _stream_name(value):
                        cmd["opaque"] = True
                    else:
                        self.run_file(value, via + [name], cmd)
                if _kind(name) == "sed":   # its script and -f files as GNU sed and BSD sed read its words
                    for script, files in dict.fromkeys(_sed_options(args, bsd) for bsd in (False, True)):
                        if script is not None:
                            self.scan("sed", script, pid, via + [name + " code"], cmd)
                        for path in files:
                            if not _stream_name(path):
                                self.run_file(path, via + [name], cmd)
                elif (code := _code_arg(_kind(name), args)) is not None:
                    self.scan(_kind(name), code, pid, via + [name + " code"], cmd)
                elif _kind(name) in CODE_FLAGS and (i := _script_operand(_kind(name), args)) is not None:
                    # a script the line may write
                    self.run_file(args[i], via + [name], cmd, gives=args[i + 1:], unread=unreadable[i + 1])
                if _kind(name) == "perl":   # a file operand `cmd|` or `|cmd` runs where <> (-n, -p) opens it
                    code_words = {i for i, _ in _code_words("perl", args)}
                    for i, a in enumerate(args):
                        if i not in code_words and not a.startswith("-") and (piped := _pipe_opened([a])):
                            self.run_text(piped, via + [name + " <>"], cmd)
            break
        return cmds + windows

    def scan(self, kind, code, pid, via, cmd=None):
        """Follow the commands a program runs (see _CALL); sed's `s///e`, which runs what the input holds, makes
        `cmd` opaque. What it runs belongs to the program's span (_learned's `within`)."""
        at, inner = _place(code)
        self.ctx["placed"].append(("interp", at, inner, self.within))
        outer, self.within = self.within, at or self.within
        try:
            self.read_program(kind, code, pid, via, cmd)
        finally:
            self.within = outer

    def read_program(self, kind, code, pid, via, cmd):
        kind = _JS_KIND.get(kind, kind)
        if kind == "sed":   # a file it writes is tee's, one it reads cat's; e runs its command
            for what, arg in dict.fromkeys(c for bsd in (False, True) for c in _sed_commands(code, bsd)):
                if what != "e":
                    self.emit(["tee" if what == "w" else "cat", arg], pid, via, [False, False])
                elif arg:
                    self.nested(arg, via)
                elif cmd is not None:
                    cmd["opaque"] = True   # e alone and s///e run the pattern space
            return
        # (Python's and Node's calls take parentheses: `spawn } from "child_process"` is no call)
        calls, loose = _py_calls(code) if kind == "python" else _PY_CALL if kind == "node" else _CALL, False
        for m in calls.finditer(code):
            if kind == "python" and m.group(1) == "exec" or kind in _RUNS and re.fullmatch(_RUN_NAMES[kind], m.group(1)):
                continue   # Python's exec runs Python, not a shell; Perl's and Ruby's runners: runs()
            i = m.end()
            items, end = _call_args(kind, code, i, "(" in m.group(2), self.charge)
            self.charge(end - i)   # overlapping calls read the same text again
            first = items[0] if items else None
            loose |= calls not in (_CALL, _PY_CALL) and not isinstance(first, (tuple, list))
            words = [w for it in items for w in ([it] if isinstance(it, tuple) else it or [])]
            if isinstance(first, tuple):   # a command line (system's, a shell=True string) or a program's name
                self.nested(_text_of(first), via)
            # every literal is the argv, the call's own words or a list's or tuple's (spawnSync("git", ["push"]));
            # exec's and spawn's first is the file, then the argv (os.execlp("git", "git", "push")); an argument the
            # code makes at run time (`chr(45) + "f"`, f"{rev}:f", "%s" % x) is a value the parser doesn't know there,
            # read as an unknown variable is (_arg_text)
            if isinstance(first, list) or len(words) > 1:
                self.argv(words, pid, via)
                if len(words) > 2 and re.match(r"exec|spawn", m.group(1).rsplit(".", 1)[-1]):
                    self.argv(words[1:], pid, via)
        # Perl's and Ruby's open of a pipe ("|cmd", "cmd|", or "-|" and the command's words: open_pipe); awk's "cmd" |
        # getline and print | "cmd" (a shell there runs what the program prints: each of its literals)
        for m in _OPENS[kind].finditer(code) if kind in _OPENS else ():
            items, end = _call_args(kind, code, m.end(), bool(m.group(2)), self.charge)
            self.charge(end - m.end())
            self.open_pipe(kind, m, items, pid, via, cmd)
        for body, printed in _awk_pipes(code) if kind == "awk" else ():
            text = _c_unescape("awk", body)
            self.nested(text, via)
            loose |= printed and bool(w := text.split()) and base_name(w[0]) in SHELLS
        loose |= self.runs(kind, code, pid, via, cmd)
        # a delete of a folder and all it holds (shutil.rmtree, fs.rmSync, File::Path's rmtree, FileUtils.rm_rf): rm -rf
        # of its first argument, so TK-D004 and the other delete rules read it
        for m in _DELETES[kind].finditer(code) if kind in _DELETES else ():
            items, end = _call_args(kind, code, m.end(), "(" in m.group(), self.charge)
            self.charge(end - m.end())
            if items and isinstance(items[0], tuple):
                self.argv([("rm",), ("-rf",), items[0]], pid, via)
        # a write of a file (Python's open in a writing mode, Path(…).write_text, fs.writeFileSync, File.write, a copy or
        # rename's target): tee of it, so the file rules read it as the shell's writes are (an append to known_hosts
        # too: only the shell's `>>` and tee -a are read as appends)
        for m in _WRITES[kind].finditer(code) if kind in _WRITES else ():
            if m.group("path"):   # Path("…").write_text(…): its literal
                if kind == "python" and m.group("open"):   # Path("…").open(…): a write only in a writing mode
                    items, end = _call_args(kind, code, m.end(), "(" in m.group(), self.charge)
                    self.charge(end - m.end())
                    mode = _text_of(items[0]) if items and isinstance(items[0], tuple) else \
                        (k.group(2) if (k := _MODE_KEYWORD.search(code[m.end():end])) else None)
                    if mode and re.search(r"[waxc+]", mode):
                        self.argv([("tee",), (m.group("path"),)], pid, via)
                    continue
                self.argv([("tee",), (m.group("path"),)], pid, via)
                continue
            items, end = _call_args(kind, code, m.end(), "(" in m.group(), self.charge)
            self.charge(end - m.end())
            target = _written(kind, m.group("call"), items, code[m.end():end])
            if target is not None:
                self.argv([("tee",), target], pid, via)
        # a spawner given a name, not a literal: what it runs may be any of the code's literals, each read as shell (one
        # that isn't shell leaves the program unreadable)
        for text in _literals(kind, code, self.charge) if loose else ():
            depth = self.ctx["depth"]
            try:
                self.nested(text, via)
            except ParseError:
                if self.ctx["work"][0] > MAX_WORK or cmd is None:
                    raise
                self.ctx["depth"], cmd["opaque"] = depth, True

    def runs(self, kind, code, pid, via, cmd):
        """What interpreter code runs: the commands of its calls (Perl's and Ruby's _RUNS, Ruby's send of one too;
        the others' shell_calls) and of its quoted commands (_quoted_runs: qx, %x, backquotes, PHP's too), and the code
        of its evals (_EVALS), read again as code. A command or code the program makes at run time (an argument that
        isn't a literal, a value interpolated into a shell line, a method named at run time, a here-doc run as a
        command, code no eval names: _CODE_RUNS, _perl_ee) holds `cmd`; so does a runner taken by reference (_TAKEN).
        Returns whether the code may run any of its literals so (read loose)."""
        for k, opening in _quoted_runs(kind, code):
            got = _delimited(code, k, opening)
            self.charge((len(code) if got is None else got[1]) - k)
            if got is not None:   # (one that never closes is no command: the program doesn't compile)
                self.run_text([_quoted(got[0], "'")] if kind == "perl" and opening == "'" else
                              _decoded(kind, '"', got[0]), via, cmd)
        read = 0   # (an eval in another's literal is that one's code: read there, not again here)
        for m in _EVALS[kind].finditer(code) if kind in _EVALS else ():
            if m.start() < read:
                continue
            opened = _call_open(kind, code, m.end())
            if opened and not (kind == "perl" and code[opened[0]:opened[0] + 1] == "{" and not opened[1]):   # BLOCK
                read = self.eval_call(kind, code, *opened, pid, via, cmd)
            elif kind == "perl" and re.match(r"\s*(?:;|\)|$)", code[m.end():m.end() + 64]):   # eval of $_
                self.hold(cmd, "code")
        built = kind in _CODE_RUNS and bool(_CODE_RUNS[kind].search(code)) or \
            kind == "perl" and _perl_ee(code, self.charge)
        if built:
            self.hold(cmd, "code")
        if kind not in _RUNS:
            return self.shell_calls(kind, code, pid, via, cmd) or built
        for m in _RUNS[kind].finditer(code):
            if opened := _call_open(kind, code, m.end()):
                self.run_call(kind, m.group(m.lastindex), code, *opened, pid, via, cmd)
        for m in _SEND.finditer(code) if kind == "ruby" else ():
            if not (opened := _call_open(kind, code, m.end())):
                continue
            name = _SYMBOL.match(code, opened[0])
            after = name and code[name.end():name.end() + 1]
            if not name or after not in (",", ")" if opened[1] else ";", "\n", ""):   # a method named at run time
                self.hold(cmd, "code")
                continue
            name, start = name.group(2) or name.group(3) or name.group(5), name.end() + (after == ",")
            if re.fullmatch(_RUN_NAMES[kind] + "|`", name):
                self.run_call(kind, name, code, start, opened[1], pid, via, cmd)
            elif _EVALS[kind].fullmatch(name):
                self.eval_call(kind, code, start, opened[1], pid, via, cmd)
        for m in _PERL_IPC.finditer(code) if kind == "perl" and "IPC::" in code else ():
            if not (opened := _call_open(kind, code, m.end())):
                continue
            items, end = _call_args(kind, code, *opened, self.charge)
            self.charge(end - opened[0])
            if kw := _IPC_COMMAND.search(code, opened[0], end):
                items = _call_args(kind, code, kw.end(), opened[1], self.charge)[0][:1]
            self.run_words(items[_PERL_IPC_AT.get(m.group(1), 0):], pid, via, cmd)
        if _HEREDOC_RUN.search(code):
            self.hold(cmd, "code")
        if _TAKEN[kind].search(code):
            self.hold(cmd, "code")
            return True
        return built

    def shell_calls(self, kind, code, pid, via, cmd):
        """The command each of Python's, Node's, PHP's, Lua's and awk's process calls runs (_SHELL_CALLS; read as a
        runner's arguments, run_words, where scan's _CALL reading doesn't): one the code makes at run time holds `cmd`,
        as do awk's pipe to or from a command it makes (`c | getline`, `print | c`: _awk_computed_pipe) and a runner
        taken as a value (_py_taken, _node_taken, _SHELL_TAKEN). Returns whether one did (read loose)."""
        calls = _py_calls(code) if kind == "python" else _node_calls(code) if kind == "node" else _SHELL_CALLS.get(kind)
        # (a runner taken as a value may run any of the code's literals)
        loose = kind == "awk" and _awk_computed_pipe(code) or kind == "python" and _py_taken(code) or \
            kind == "node" and _node_taken(code) or \
            kind in _SHELL_TAKEN and bool(_SHELL_TAKEN[kind].search(_BLANK_STR["'\""].sub('""', code) if kind == "lua" else code))
        if loose:
            self.hold(cmd, "code")
        for m in _PHP_INCLUDE.finditer(code) if kind == "php" else ():   # (a data: URL's code; a stream's or value's held)
            items, end = _call_args(kind, code, m.end(), bool(m.group(1)), self.charge)
            self.charge(end - m.end())
            path = _text_of(items[0]) if items and isinstance(items[0], tuple) and None not in items[0] else None
            if path is not None and path.startswith("data:"):
                self.read_code(kind, _data_url(path), pid, via + ["include"], cmd)
            elif path is None or path.startswith("php:"):
                self.hold(cmd, "code")
        for m in _OPTION_RUNS.finditer(code) if kind == "node" else ():
            items, end = _call_args(kind, code, m.end(), True, self.charge)
            self.charge(end - m.end())
            if m.group(1) == "Command":   # (its program, then its args)
                listed = _option_list(code, m.end(), end, "args", self.charge) or []
                self.run_words([items[0] if items else None, *listed], pid, via, cmd, argv=True)
            elif not (items and isinstance(items[0], list)):   # (a list first: _CALL's reading)
                listed = _option_list(code, m.end(), end, "cmd", self.charge)
                self.run_words([listed if listed is not None else None], pid, via, cmd)
        for m in _bun_shell(code).finditer(code) if kind == "node" and "bun" in code.lower() else ():
            if lit := _string_at(kind, code, m.end() - 1, self.charge):   # (Bun's shell reads its template as a line)
                self.run_text(lit[0], via, cmd)
        for m in _PYDOC_PAGER.finditer(code) if kind == "python" else ():   # (its command is its second argument)
            items, end = _call_args(kind, code, m.end(), True, self.charge)
            self.charge(end - m.end())
            self.run_words(items[1:2] or [None], pid, via, cmd)
        for m in calls.finditer(code) if calls else ():
            items, end = _call_args(kind, code, m.end(), m.group().rstrip().endswith("("), self.charge)
            self.charge(end - m.end())
            if calls is _PY_CALL and not (_PY_SHELL.fullmatch(m.group(1)) or _SHELL_TRUE.search(code, m.end(), end)):
                continue   # (asyncio.run(…), x.call(…): a name a lookup at run time may also give)
            if items and (items[0] is None or isinstance(items[0], tuple) and None in items[0]):
                self.hold(cmd, "code")
                loose = True
            # read here only a call scan's own reading (_CALL) doesn't find: Node's runner under a name of the code's,
            # Lua's `os.execute"…"`
            at = m.start() if kind == "lua" else m.start() + re.search(r"[\w$]+(?=\s*\(\s*$)", m.group()).start()
            if kind != "python" and not _CALL.match(code, at):
                self.run_words(items, pid, via, cmd)
        return loose

    def run_call(self, kind, name, code, start, paren, pid, via, cmd):
        """A runner's call (_RUNS, or Ruby's Kernel#` by name) whose arguments start at `start`: its command read
        (run_words; readpipe's and Kernel#`'s last argument: Perl's comma operator), each of Ruby's pipeline*'s
        arguments one; Perl's `system { "prog" } LIST` runs its block's program with LIST's words after their first."""
        block = kind == "perl" and not paren and code[start:start + 1] == "{"
        if block:
            got = _delimited(code, start + 1, "{")
            if got is None:
                return
            self.charge(got[1] - start)
            prog, start = _arg_text(kind, code, start + 1, got[1] - 1, self.charge) or None, got[1]
        items, end = _call_args(kind, code, start, paren, self.charge)
        self.charge(end - start)
        if block:
            words = [w for it in items for w in ([it] if isinstance(it, tuple) else it or [])]
            self.run_words([prog, *words[1:]], pid, via, cmd, argv=True)
        elif name.startswith("pipeline"):
            for item in items:
                self.run_words([item], pid, via, cmd)
        else:
            self.run_words(items[-1:] if name in ("readpipe", "`") else items, pid, via, cmd)

    def run_words(self, items, pid, via, cmd, argv=False):
        """Run a runner's arguments (_call_args's items): one literal is a shell line (run_text), more (or a list, or
        `argv`) a program and its words. A program the code makes at run time holds `cmd`."""
        if not items:
            return
        if items[0] is None:
            self.hold(cmd, "code")
            return
        if isinstance(items[0], tuple) and not argv and len(items) == 1:
            self.run_text(items[0], via, cmd)
            return
        words = [w for it in items for w in ([it] if isinstance(it, tuple) else it or [])]
        if words:
            self.argv(words, pid, via)

    def eval_call(self, kind, code, start, paren, pid, via, cmd):
        """An eval whose arguments start at `start`: a literal's text read as the program's own code (up to MAX_DEPTH
        evals deep), any other argument held. Returns where its arguments end."""
        items, end = _call_args(kind, code, start, paren, self.charge)
        self.charge(end - start)
        text = items[-1] if kind == "node" and items else items[0] if items else None   # (Function(a, b, code))
        if not isinstance(text, tuple) or None in text:
            self.hold(cmd, "code")
            return end
        self.read_code(kind, _text_of(text), pid, via + ["eval"], cmd)
        return end

    def read_code(self, kind, text, pid, via, cmd):
        """`text` read as the program's own code (an eval's literal, a data: URL PHP includes), up to MAX_DEPTH deep:
        past it `cmd` is held."""
        if self.ctx.get("evals", 0) >= MAX_DEPTH:
            self.hold(cmd, "code")
            return
        self.ctx["evals"] = self.ctx.get("evals", 0) + 1
        try:
            self.scan(kind, text, pid, via, cmd)
        finally:
            self.ctx["evals"] -= 1

    def open_pipe(self, kind, m, items, pid, via, cmd):
        """Perl's open (`m`: _OPENS's match; a filehandle, then a mode: `-|` or `|-` and the command, as a runner's
        arguments, or a 2-argument open's text, _pipe_opened; IO::File->new's are open's after its filehandle) and
        Ruby's (its first argument, read as a 2-argument open's text). A command or a text the code makes at run time
        holds `cmd` for Perl's and for Ruby's open, Kernel.open, URI.open and IO.read and its kin with parentheses
        (File.open runs no command, and a word in prose is no call)."""
        texts = [it for it in items if isinstance(it, tuple)]
        before = m.string[max(0, m.start() - 64):m.start()]
        holds = kind == "perl" or bool(m.group(2)) and (m.group(1) != "open" or bool(_KERNEL_OPEN.search(before)))
        if kind == "ruby" or m.group(1) != "open":
            items = [None, *items[:1 if kind == "ruby" else None]]
        for n, it in enumerate(texts):   # (each text a pipe may open, as before: a 3-argument open's file's too)
            text = _text_of(it).strip()
            if text in ("-|", "|-") and texts[n + 1:]:   # one word is a shell's line, more a command's words
                if len(texts) == n + 2:
                    self.nested(_text_of(texts[n + 1]), via)
                else:
                    self.argv(texts[n + 1:], pid, via)
                break
            if text.startswith("|") or text.endswith("|"):
                self.nested(text.strip("|"), via)
        if len(items) < 2:
            return
        mode = items[1]
        if not isinstance(mode, tuple):
            if mode is None and holds:
                self.hold(cmd, "code")
        elif len(items) > 2:
            if _text_of(mode).strip() in ("-|", "|-"):
                self.run_words(items[2:], pid, via, cmd)
        elif (piped := _pipe_opened(mode)) is False:
            if holds:
                self.hold(cmd, "code")
        elif piped is not None:
            self.run_text(piped, via, cmd)

    def run_text(self, pieces, via, cmd):
        """A shell line interpreter code runs (_string_at's pieces), read as its commands; `cmd` held when the parser
        can't read all of it: a value made at run time (one interpolated into the line may hold any shell syntax:
        `; rm …`), or text it can't parse."""
        if None in pieces:
            self.hold(cmd, "code")
        depth = self.ctx["depth"]
        try:
            self.nested(_text_of(pieces), via)
        except ParseError as e:
            if self.ctx["work"][0] > MAX_WORK or cmd is None:
                raise
            self.ctx["depth"] = depth
            self.hold(cmd, e.cause)

    @staticmethod
    def hold(cmd, cause):
        """Hold `cmd`: the parser can't read what it runs (engine._unread_cause gives `cause`, the first one found)."""
        if cmd is None:
            raise ParseError("interpreter code runs a command the parser can't read")
        cmd["opaque"], cmd["unread"] = True, cmd.get("unread") or cause

    def argv(self, words, pid, via):
        """Run `words` (each _arg_text's pieces) as a command: its literals, or with a value the code makes at run time
        read as an unknown variable in its place."""
        if all(None not in w for w in words):
            self.emit(["".join(w) for w in words], pid, via, [False] * len(words))
        else:
            self.nested(" ".join("".join('"%s"' % UNKNOWN if p is None else shlex.quote(p) for p in w) or "''"
                                 for w in words), via)

    def read_heredocs(self):
        docs, self.heredocs = self.heredocs, []
        s = self.s
        for d in docs:
            lines, start = [], self.i
            while True:
                if self.i >= len(s):
                    raise ParseError(f"heredoc {d['delim']} not terminated")
                j = s.find("\n", self.i)
                end = len(s) if j < 0 else j
                parts, at, self.i = [s[self.i:end]], self.i, min(end + 1, len(s))
                # an unquoted heredoc: bash deletes a backslash-newline before it compares a line with the delimiter
                while d["expand"] and j >= 0 and (len(parts[-1]) - len(parts[-1].rstrip("\\"))) % 2:
                    parts[-1] = parts[-1][:-1]
                    j = s.find("\n", self.i)
                    end = len(s) if j < 0 else j
                    parts.append(s[self.i:end])
                    self.i = min(end + 1, len(s))
                line = "".join(parts)
                if (line.lstrip("\t") if d["strip"] else line) == d["delim"]:
                    break
                lines.append(line)
            body = "\n".join(lines)
            end = max(start, at - 1)   # (before the end line's own line end)
            if self.base is not None and s[start:end] == body:   # the line holds it as written: its expansions run
                lit = not (d["expand"] and re.search(r"[$`\\]", body))
                body = _placed(body, (self.base + start, self.base + end), (self.base + start, self.base + end)
                               if lit else None, lit)
            for c in d["cmds"]:
                c["stdin"].append(body)
            # a data heredoc's body, unless a command substitution in it runs (what it runs may read a heredoc of its
            # own, which only this text holds)
            if d["data"] and not d["via"] and not (d["expand"] and re.search(r"\$\(|`", body)):
                if d.get("always_data"):
                    self.ctx["always_cut"].append((start, at))
                else:
                    d["step"]["marks"].append((start, at))
            shell, interp = _stdin_shell(d["cmds"]), _stdin_interpreter(d["cmds"])
            # an unquoted heredoc's substitutions run now, in this shell (in its quotes too, which are text here), and
            # what reads it gets the text they and its escapes make; one whose value the parser can't name (unsafe's code
            # reading) may make code that a shell reading it, or a script it is copied into, runs; at's or batch's runs
            # later, outside the call (engine._SCHEDULED): only text the line makes is
            text = empty = body
            if d["expand"]:
                p, parts, first = self.parser(body, d["via"] + ["<<"]), [], len(self.ctx["cmds"])
                p.known = d["known"]   # what the line knew at its command
                text = p.dquote(None, buf=parts)
                # as written, placed; else what its expansions make, which may be a variable's the line gives
                # elsewhere: not placed
                text = body if text == body else text
                made, code = _prints(self.ctx["cmds"][first:], self.ctx), not shell or shell["argv"][0] in SHELLS
                d["unknown"] = any(isinstance(x, _Expansion) and p.unsafe(x, made, code) for x in parts)
                if shell and d["unknown"]:
                    shell["opaque"] = True
                # and with each expansion as what it is when its variable is empty, as words are read again: a
                # shell reading `$'\163${X}\165\144\157'` runs sudo
                empty = "".join(x.empty if isinstance(x, _Expansion) else x for x in parts)
                empty = body if empty == body else empty
            d["text"] = text   # what a file it is copied into holds (run_file)
            if shell:
                for code in dict.fromkeys((text, empty)):
                    self.nested(code, shell["via"] + [shell["argv"][0] + " <<"])
            elif interp:
                self.program(interp, text, " <<")

    def header_braces(self, raw, home=False):
        """The words bash's brace expansion makes of a loop header's word `raw`, each (its text, whether it is a
        pattern bash then globs), or None when it makes none or one it makes isn't readable (with `home`, an expansion
        in it but $HOME's): the loop's values are then unknown, as before."""
        try:
            pieces = _brace(raw, self.charge, self.ctx["brace"] + len(raw))
        except ParseError:
            return None
        made = [w for w in map(self.relex, pieces or ()) if w]
        if not made or any(expanded and not (home and not re.search(r"[$`]", _HOME_VARIABLE.sub("", text)))
                           for text, _, _, expanded in made):
            return None
        self.ctx["brace"] -= sum(len(p) + 1 for p in pieces) - 1 - len(raw)
        return [(text, g) for text, _, g, _ in made]

    def header_pattern(self, text):
        """The values a loop header's pattern `text` gives the loop's variable: the pattern as the body would read it
        written in, each name it may make (_unglob), and empty, as a value the line can't name is (second readings, as
        the pattern's own names are). On a line that makes files the pattern may name one: a reading that runs the
        pattern as a script or code holds it (emit's unreadable word)."""
        made = _unglob(text, self.ctx["globopts"], self.ctx["work"]) + [""] if self.ctx["readings"] else []
        self.ctx["more"] |= bool(made)
        return [text] + made

    def relex(self, piece):
        """word() over one word a brace expansion or $IFS made (_brace refuses a substitution in it), or None for an
        empty one (a backslash-newline alone too), which bash drops."""
        saved = self.s, self.i
        self.s, self.i = piece, 0
        try:
            word = self.word()
            return word if word and word[1] else None
        finally:
            self.s, self.i = saved

    def word(self):
        """Return (text, raw source, has an unquoted glob or brace expansion, has a parameter expansion or command
        substitution), or None at an operator or the end. The raw source leaves out an unquoted backslash-newline:
        bash deletes it before it reads the word, so `ti\\<newline>me` is the keyword time. self.vanish: the word is only
        unquoted parameter expansions and command substitutions, which bash drops when they expand to nothing. self.cut:
        its text in each second reading (simple()): as written; with each expansion that has a word as that word
        (_Expansion.alt: ${X:+w} is w); with each of those empty, as bash joins an empty one into the rest of the word;
        and with only those empty that touch a character other than / = : , @ (`${X}push`, not `repos/$R/x`, which
        rules read as built at run time); each again keeping a bare $HOME. A word that is only those is empty in each,
        but where one of them has a word. self.readings: each text it makes as its expansions combine (ways()), None past
        MAX_READINGS; self.parts and self.ways_: its pieces and their ways, which simple() combines across words."""
        s, start, buf, bare, exp, joins, alone, ifs = self.s, self.i, [], [], self.ctx["exp"], [], True, []
        unsplit = sep = False
        first_word, self.first_word = self.first_word, False
        first = len(self.ctx["cmds"])   # the commands its substitutions run follow
        while self.i < len(s):
            if m := _PLAIN.match(s, self.i):   # a run of plain characters, read in one step
                alone = False
                bare.append(m.group())
                buf.append(m.group())
                self.i = m.end()
                continue
            c = s[self.i]
            if c in "<>" and self.peek(1) == "(":
                alone = False   # a process substitution is a file name, never nothing
                at, first = self.i, len(self.ctx["cmds"])
                self.i += 2
                self.ctx["exp"] += 1
                self.sub(c + "()")
                if len(self.ctx["cmds"]) == first:   # bash 5 makes an empty one nothing (<()x is x)
                    raise ParseError("an empty process substitution is not supported")
                buf.append(s[at:self.i])
                continue
            if c in " \t\n;&|()<>":
                break
            if c == "\\":
                # a `\` after a word's bare leading ~ or, in an argument, drive (C:) or home or drive variable
                # ($env:HOMEDRIVE, $HOME, %USERPROFILE%) is a Windows path separator (~\x: a folder in the home;
                # C:\Users\me, a user's home; C:\, a drive's root), read as / to the word's end; bash expands no ~
                # there (~\x is the name ~x), so it is no home either way, and ~\ alone is the home as PowerShell
                # reads it. A command's first word keeps bash's reading (emit() also reads it as Windows runs it)
                # (the same after a PowerShell option's colon: -Path:~\x)
                opt = None if first_word or len(buf) > 5 else _PS_COLON.match("".join(buf))
                root = "".join(buf)[opt.end():] if opt else None
                sep = sep or buf == bare and len(buf) == 1 and (
                    buf[0] == "~" or not first_word and _DRIVE_WORD.fullmatch(buf[0])) or \
                    not first_word and len(buf) < 5 and _VARIABLE_WORD.fullmatch("".join(buf)) is not None or \
                    root is not None and (buf == bare and (root == "~" or _DRIVE_WORD.fullmatch(root) is not None) or
                                          _VARIABLE_WORD.fullmatch(root) is not None)
                if self.at("\\\n") and (not sep or _OPTION_LINE.match(s, self.i + 2)):   # (a line of options goes on)
                    joins.append(self.i)
                else:
                    ch = s[self.i + 1:self.i + 2]
                    alone = False
                    if sep and ch in ("", " ", "\t", "\n", "\r", ";", "|", "&", ")"):   # a separator before a blank,
                        buf.append("/")   # the end of a line or an operator: the word ends (bash escapes what follows)
                        self.i += 1
                        break
                    buf.append("/" + ("" if ch == "\\" else ch) if sep else ch)   # (`\\` is one separator, as `\` is)
                self.i += 2
            elif c == "'":
                alone = False
                j = s.find("'", self.i + 1)
                if j < 0:
                    raise _Unclosed("unterminated '")
                buf.append(s[self.i + 1:j])
                self.i = j + 1
            elif c == '"' or self.at('$"'):   # $"...": "..." translated
                n = len(buf)
                self.i += 1 + (c == "$")
                self.dquote('"', buf=buf)
                inner = [p for p in buf[n:] if p]   # one expansion, read to where bash ends it, is all of "$@"
                alone = alone and c == '"' and len(inner) == 1 and isinstance(inner[0], _Expansion) and \
                    bool(_ALL_ITEMS.match(inner[0]))
            elif c == "$":
                at = self.i
                buf.append(self.dollar(False))
                alone = alone and isinstance(buf[-1], _Expansion)
                if buf[-1] in ("$IFS", "${IFS}") and "IFS" in self.known and not self.ctx["any_set"]:
                    ifs.append((at, self.i))
                elif _IFS_EXPANSION.match(buf[-1]):   # bash splits the word at what it may expand to,
                    unsplit = True                            # which the parser can't tell: its command is held
            elif c == "`":
                buf.append(self.backtick())
        if self.i == start:
            return None
        known = {} if self.ctx["any_set"] else self.known   # a known variable reads as written, never empty
        given = buf
        # a word with no expansion (each one counts in exp) is its text alone: none of what follows reads more of it
        plain = self.ctx["exp"] == exp
        self.exps = [] if plain else [p for p in buf if isinstance(p, _Expansion)]   # as written (simple)
        # a variable the line surely gave one literal expands to it, as bash runs it; unquoted, only a literal bash
        # neither splits nor globs (the others are fill()'s slots); none on a line that names IFS (literal())
        if self.ctx["exp"] != exp:
            buf = [v if isinstance(p, _Expansion) and (v := self.literal(p)) is not None else p for p in buf]
            # an unquoted pattern a known value holds globs as one written there would (`X='*'; eval echo $X`)
            vglob = any(isinstance(p, _Expansion) and not p.quoted and (m := _PLAIN_VARIABLE.fullmatch(p)) and
                        any(re.search(r"[*?[]", v) for v in known.get(m.group(1), ())) for p in buf)
        else:
            vglob = False
        text = "".join(buf)
        # a substitution in a subscript the word's literal text holds (x='a[$(cmd)]'): bash runs it wherever it
        # evaluates the value as a name or a number (analyse)
        if "$(" in text or "`" in text:
            # (an expansion is ${_} there, a value the line doesn't give: git${X} is a name it builds)
            literal = text if self.ctx["exp"] == exp else \
                "".join("${_}" if isinstance(p, _Expansion) else p for p in buf)
            if _SUBSTITUTION.search(literal) and _subscript_substitution(literal):
                self.ctx["subscripts"].append((literal, tuple(self.via)))
        self.vanish, self.cut, self.ifs, self.slots, self.full = False, (text,) * 6, ifs, None, False
        self.unsplit = unsplit   # an unquoted IFS expansion the parser can't split at (simple: held)
        # bash splits what an unquoted expansion expands to at IFS's characters (a blank, by default): its values
        # (its own, a word a ${F=w} gave, a literal the line gave a variable it doesn't know here: ways, maybe) are
        # read split
        # (self.splits: simple's combinations; fill() splits a known literal). self.values, with the known literals and
        # a number's characters, are held where the line may give IFS one of their characters, and so are the literals
        # given only later (a loop may run it first) of the variables it reads but doesn't know (_made_text)
        self.values, self.splits, self.unknown_names = ([], False, []) if self.ctx["exp"] != exp else ((), False, ())
        for p in buf if self.ctx["exp"] != exp else ():
            if isinstance(p, _Expansion) and not p.quoted:
                n = _value_of(p)
                own = [v for v in (*(p.values or ()), p.empty, p.alt or "", *self.ctx["defaults"].get(n, ()),
                                   *self.maybe(n, known)) if v and v != p]
                self.splits = self.splits or any(re.search(r"[ \t\n]", v) for v in own)
                self.values += own + list(known.get(n, ())) + ["-0123456789"] * bool(p[:3] == "$((" or
                                                                                    _NUMBER.fullmatch(p))
                if n and n not in known:
                    self.unknown_names.append((n, len(self.ctx["given"].get(n, ()))))
        # and each way its expansions combine (ways): None past MAX_READINGS, an unread word. A plain variable the line
        # knows is read as written here: its literals are fill()'s
        if plain:
            self.parts, self.ways_, self.readings = list(buf), {}, (text,)
            self.spliced = self.unknown = self.joined = self.given = False
            self.expanded = frozenset()
        else:
            self.parts = [str(p) if isinstance(p, _Expansion) and (m := _PLAIN_VARIABLE.fullmatch(p)) and
                          m.group(1) in known else p for p in buf]
            self.ways_ = self.ways(self.parts)
            readings = None if self.ways_ is None else self.combine(self.parts, self.ways_)
            self.readings = None if readings is None else tuple(readings)
            made = _prints(self.ctx["cmds"][first:], self.ctx)
            self.spliced = any(isinstance(p, _Expansion) and self.unsafe(p, made) for p in buf)
            self.unknown = any(isinstance(p, _Expansion) and self.unsafe(p, made, True) for p in buf)
            self.expanded = frozenset(m.group(1) for p in buf if isinstance(p, _Expansion)
                                      for m in [_VARIABLE_NAME.match(p)] if m)   # (_Expanded's names)
            # a parameter the parser didn't replace by its literal (a number's aside): what it joins may hold a
            # subscript arithmetic would run (`Z=$X$Y` of X='a[$' and Y='(cmd)]')
            self.joined = any(isinstance(p, _Expansion) and p[:2] != "$(" and p[:1] != "`" and
                              not _NUMBER.fullmatch(p) for p in buf)
            self.given = any(p is not q for p, q in zip(given, buf))   # a known variable's literal is in the word
        self.alone = alone and self.ctx["exp"] != exp   # only unquoted expansions: gone when they are empty
        if self.ctx["exp"] != exp:
            # every expansion in the word is a variable the line gives literals
            self.full = not self.ctx["ifs_named"] and all(
                not isinstance(p, _Expansion) or (m := _PLAIN_VARIABLE.fullmatch(p)) and known.get(m.group(1))
                for p in buf if p)
            pieces, glued, j = [str(p) if (m := _PLAIN_VARIABLE.fullmatch(p)) and m.group(1) in known else p
                                for p in buf if p], set(), 0
            # the text with each known variable that has literals as a slot, (name, quoted), for fill()
            slots = [(m.group(1), p.quoted) if isinstance(p, _Expansion) and (m := _PLAIN_VARIABLE.fullmatch(p)) and
                     known.get(m.group(1)) else p for p in buf if p]
            self.slots = slots if any(isinstance(p, tuple) for p in slots) else None
            self.vanish = alone and all(isinstance(p, _Expansion) and not p.empty for p in pieces)
            while j < len(pieces):   # each run of expansions, and whether it touches such a character
                k = j
                while k < len(pieces) and isinstance(pieces[k], _Expansion):
                    k += 1
                if j < k and (j and pieces[j - 1][-1] not in "/=:,@" or k < len(pieces) and pieces[k][0] not in "/=:,@"):
                    glued.update(range(j, k))
                j = k + 1

            def cut(keep, home=False):   # home: a $HOME and a default's word as written are kept
                return "".join(p if not isinstance(p, _Expansion) or keep(i, p) else p.word if home else p.empty
                               for i, p in enumerate(pieces))
            empty = cut(lambda i, p: False), cut(lambda i, p: _HOME_WORD.fullmatch(p), True)
            alt = "".join((p.empty if p.alt is None else p.alt) if isinstance(p, _Expansion) else p for p in pieces)
            self.cut = (empty[0], alt) + empty * 2 if self.vanish else (text, alt) + empty + (
                cut(lambda i, p: i not in glued), cut(lambda i, p: i not in glued or _HOME_WORD.fullmatch(p), True))
        bare = self.bare = "".join(bare)   # neither pattern backtracks: each scan from a `[` or `{` stops at the next bracket
        glob = _GLOB.search(bare) or "{" in bare and any("," in b or ".." in b for b in re.findall(r"\{[^{}]*\}", bare))
        raw = "".join(s[a + 2:b] for a, b in zip([start - 2] + joins, joins + [self.i])) if joins else s[start:self.i]
        return text, raw, bool(glob) or vglob, self.ctx["exp"] != exp

    def sub(self, label):
        saved = self.via, self.out, self.progs, self.data, self.data_steps, self.gone, self.gone_weights, self.pieces, dict(self.known), \
            dict(self.fold_info), self.inherit, self.piped
        self.via, self.out, self.progs, self.data, self.data_steps = self.via + [label], [], [], set(), []
        self.gone, self.gone_weights, self.pieces = [{} for _ in range(12)], {}, []
        self.inherit = self.inherit or self.piped or bool(self.blocks)   # the stdin of the command it is in
        self.list(")")
        self.flush()
        self.via, self.out, self.progs, self.data, self.data_steps, self.gone, self.gone_weights, self.pieces, self.known, \
            self.fold_info, self.inherit, self.piped = saved   # a subshell's own

    def arith(self):
        """Read `$(( ))` from after its `$((`, running the substitutions in it; dollar() calls it only when the text
        has `$(` or a backtick and skips any other `$(( ))` unread. It must end in `))`: bash runs `$((cmd) )` as a
        subshell. Held: a single quote or `$'` (bash does not quote with `'` here, so a substitution inside one still
        runs); a newline; brackets (Bash re-expands array indices); parentheses that don't pair up; any parenthesis
        when the text has a quote, backtick or backslash (bash's counts skip quoted ones, in different places, so the
        shell could end it elsewhere); or a backtick when the text has a double quote (bash expands "..." here its
        own way)."""
        self.enter()
        s, start, depth, first = self.s, self.i, 0, len(self.ctx["cmds"])
        while self.i < len(s) and (s[self.i] != ")" or depth):
            c = s[self.i]
            if c == "\\":
                self.i += 2
            elif c == "'" or self.at("$'"):
                raise ParseError("a single quote in $(( )) that has $( or a backtick is not supported")
            elif c == '"':
                self.i += 1
                self.dquote('"')
            elif c == "$":
                self.dollar(False)
            elif c == "`":
                self.backtick()
            else:
                depth += {"(": 1, ")": -1}.get(c, 0)
                self.i += 1
        if not self.at("))"):
            raise ParseError("unterminated $((" if self.i >= len(s) else
                             "$(( that is not arithmetic (a subshell inside $( )) is not supported")
        body = s[start:self.i]
        self.charge(len(body))   # each level reads the levels inside it again
        # Bash expands an arithmetic array index a second time. If parameter
        # expansion can build a substitution there, the resulting program is
        # not present for this parser to read.
        subscript_start = body.find("[")
        subscript_end = body.find("]", subscript_start + 1) if subscript_start >= 0 else -1
        if subscript_end >= 0:
            index = body[subscript_start:subscript_end + 1]
            plain_parameters = re.sub(r"\$\{[^{}]*\}|\$[A-Za-z_][A-Za-z0-9_]*", "", index)
            if "$" in plain_parameters or "`" in index or re.search(r"\$\{[^{}]*\$\}\s*\(", index):
                raise ParseError("an expandable command in an arithmetic subscript is not supported")
            # A same-line assignment can supply text that bash evaluates again as
            # an arithmetic subscript. Its command is not available to this parse.
            line_start = self.s.rfind("\n", 0, start) + 1
            line_end = self.s.find("\n", self.i)
            if line_end < 0:
                line_end = len(self.s)
            line = self.s[line_start:line_end]
            if "$" in index and re.search(r"\$\(|`", line):
                raise ParseError("a parameterized arithmetic subscript on a line with a substitution is not supported")
        parens, level = re.findall(r"[()]", body), 0
        for p in parens:
            level += 1 if p == "(" else -1
            if level < 0:
                break
        # lean: such a line is held (TK-SHELL-PARSE), not read; read it when real commands need one (docs/limits.md)
        if level or "\n" in body or "[" in body or parens and re.search(r"[\"'`\\]", body) or '"' in body and "`" in body:
            raise ParseError("a newline, bracket, unpaired parentheses, a parenthesis with a quote, backtick or backslash, "
                             "or a backtick with a double quote in $(( )) that has $( or a backtick is not supported")
        self.made_arithmetic(first, body)
        self.i += 2
        self.leave()

    def made_arithmetic(self, first, text):
        """Arithmetic `text` whose substitutions (the commands from ctx["cmds"][first] on) read a file the line writes
        (made_files: text it makes or gives, a download's; a pattern or a name it can't read may name one; $(<f) on a
        line that writes one) is held: bash evaluates what they print, and a[$(cmd)] in it runs cmd. A program's own
        output (`$(( $(sysctl -n hw.memsize) / 1024 ))`) is read as the command it is."""
        made = self.ctx["made_files"]
        if made and _LINE_SUBSTITUTION.search(text) and (_FILE_SUBSTITUTION.search(text) or any(
                "*" in made or c["glob"] or any(base_name(w) in made for w in c["argv"][1:] + list(c.get("in", ())))
                for c in self.ctx["cmds"][first:])):
            raise ParseError("text the line makes, evaluated as arithmetic, is not supported")


    def dquote(self, term, in_dq=False, buf=None):
        """Read up to `term` ("\"", "}" or None for a heredoc body), running substitutions; return the text (`buf`:
        a list to add its pieces to instead, an _Expansion apart). In a `${...}` (term "}"; in_dq: itself inside double
        quotes), a backslash escapes any character and quotes pair up, so a `}` inside them doesn't end it (POSIX,
        bash). Unreadable there: a single quote around `$`, a backtick or a backslash; and in a double-quoted `${...}`,
        a `}` inside quotes or a single quote around `}` or `"` (bash's posix mode reads those apart). There `buf` gets
        the text without its quotes, quoted text as _Quoted, `$'…'` and `$"…"` too (bash's extquote), for the
        expansion's word (dollar)."""
        self.enter()
        s, buf, quoted = self.s, [] if buf is None else buf, False
        while True:
            if self.i >= len(s):
                if term is None:
                    break
                raise (_Unclosed if term == '"' else ParseError)(f"unterminated {term}")
            c = s[self.i]
            if term == "}" and c == "\\":
                if self.peek(1) != "\n":   # bash deletes a backslash-newline
                    buf.append(_Quoted(self.peek(1)))
                self.i += 2
                continue
            if term == "}" and not quoted and (self.at('$"') or self.at("$'")):   # "…" translated; $'…' as '…' (one
                self.i += 1   # with a backslash is held below: bash may end it at a \')
                continue
            if term == "}" and c == "'" and not quoted:
                j = s.find("'", self.i + 1)
                if j < 0 or re.search(r"[}$`\\\"]" if in_dq else r"[$`\\]", s[self.i + 1:j]):
                    raise ParseError("a single quote around a special character in ${...} is not supported")
                buf.append(_Quoted(s[self.i + 1:j]))
                self.i = j + 1
                continue
            if term == "}" and c == '"':
                quoted = not quoted
                self.i += 1
                continue
            if c == term and quoted and in_dq:
                raise ParseError("a } inside quotes in a double-quoted ${...} is not supported")
            if c == term and not quoted:
                self.i += 1
                break
            # a backslash takes $ ` \ and a newline as text, and " too but in a heredoc
            if c == "\\" and self.peek(1) and self.peek(1) in ('$`\\\n' if term is None else '$`"\\\n'):
                if self.peek(1) != "\n":
                    buf.append(self.peek(1))
                self.i += 2
            elif c == "$":
                buf.append(self.dollar(True))
            elif c == "`":
                buf.append(self.backtick())
            elif term != "}" and (m := _DQ_TEXT[term].match(s, self.i)):   # a run of text, read in one step
                buf.append(m.group())
                self.i = m.end()
            else:
                buf.append(_Quoted(c) if quoted else c)
                self.i += 1
        self.leave()
        return "".join(buf)

    def dollar(self, in_dq):
        s, start, nxt, op, pieces, first = self.s, self.i, self.peek(1), None, [], len(self.ctx["cmds"])
        if self.at("$\\\n"):   # bash deletes the backslash-newline first: what follows decides what the $ starts
            j = start + 1
            while s.startswith("\\\n", j):
                j += 2
            m = _NAME.match(s, j)
            if s[j:j + 1] in ("(", "{"):
                # lean: a $( or ${ across one is held, not read; read it if real commands write one
                raise ParseError("a backslash-newline between $ and ( or { is not supported")
            if s[j:j + 1] in ("'", '"') and not in_dq:
                self.i, nxt = j - 1, s[j]   # the $'...' or $"..." it is, read below
            elif not m:
                self.i += 1
                return "$"
            else:
                self.i = m.end()
                self.ctx["exp"] += 1
                if self.ctx["any_set"] or not self.known.get(m.group()):
                    self.ctx["unresolved"].add(m.group())
                return _Expansion("$" + m.group())
        if nxt == "'" and not in_dq:
            m = re.compile(r"((?:\\.|[^'\\])*)'", re.S).match(s, self.i + 2)
            if not m:
                raise _Unclosed("unterminated $'")
            self.i = m.end()
            return _ansi_c(m.group(1))
        if nxt == '"' and not in_dq:
            self.i += 2
            return self.dquote('"')
        if nxt not in ("(", "{", "[") and not _NAME.match(s, self.i + 1):   # a lone $ is itself: a literal
            self.i += 1
            return "$"
        self.ctx["exp"] += 1
        if self.at("$(("):
            # its text is read again for the names it reads and sets (arith_sets): each costs what a command does, so
            # a line of thousands spends the budget as its time does
            self.charge(COMMAND_COST)
            depth, j = 0, self.i + 1
            while j < len(s):
                depth += {"(": 1, ")": -1}.get(s[j], 0)
                if depth == 0:
                    break
                j += 1
            if j >= len(s):
                raise ParseError("unterminated $((")
            # arithmetic only if the inner "(" closes right before the outer ")": bash runs `$((cmd) )` as a subshell
            inner, k = 0, self.i + 2
            while k < j:
                inner += {"(": 1, ")": -1}.get(s[k], 0)
                if inner == 0:
                    break
                k += 1
            if k != j - 1:
                raise ParseError("$(( that is not arithmetic (a subshell inside $( )) is not supported")
            arithmetic_body = s[self.i + 3:j]
            if "\\\n" in arithmetic_body:   # bash joins the lines first, so the body may hold a $( this text doesn't
                raise ParseError("a backslash-newline in $(( )) is not supported")
            self.ctx["arith_names"].update(_arith_names(arithmetic_body))
            self.arith_sets(arithmetic_body)
            possible_subscript = re.sub(r"\$\{[^{}]*\}|\$[A-Za-z_][A-Za-z0-9_]*", "", arithmetic_body)
            builds_substitution = re.search(r"\$\{[^{}]*\$\}\s*\(", arithmetic_body)
            if "$(" in arithmetic_body or "`" in arithmetic_body or (
                    "[" in arithmetic_body and ("$" in possible_subscript or builds_substitution or
                                                "$" in arithmetic_body and self.line_substitutes())):
                self.i += 3
                self.arith()
            else:
                self.i = j + 1
        elif nxt == "(":
            self.i += 2
            self.sub("$()")
        elif nxt == "{":
            if s[self.i + 2:self.i + 3] in (" ", "\t", "\n", "|"):   # bash 5.3 runs it in this shell: ${ cmd; }
                raise ParseError("a ${ command; } substitution is not supported")
            self.i += 2
            self.dquote("}", in_dq, buf=pieces)
            if op := _OPERATOR.match("".join(p if type(p) is str and len(p) == 1 else "\x01" for p in pieces)):
                pieces = pieces[op.end():]   # its word
        elif nxt == "[":   # lean: bash's old $[ ] arithmetic is held, not read; read it as $(( )) if commands use it
            raise ParseError("$[ ] arithmetic is not supported")
        else:
            m = _NAME.match(s, self.i + 1)
            self.i = m.end() if m else self.i + 1
            # bash deletes a backslash-newline first, so a name runs on past one (`$X\⏎d` is $Xd)
            while s.startswith("\\\n", self.i) and m and m.group()[0] not in "0123456789@*#?$!-" and \
                    (n := re.compile(r"(?:\\\n)+\w+").match(s, self.i)):
                self.i = n.end()
        text = s[start:self.i]
        bare = text.replace("\\\n", "") if "\\\n" in text else text   # bash deletes a backslash-newline first
        if bare[1:2] in ("(", "{") and (e := _EVALUATES.match(bare)):
            self.ctx["arith"] = True
            if bare[1] == "{":   # an offset's or subscript's names: bash evaluates their values
                self.ctx["arith_names"].update(_arith_names(bare[e.end():-1]))
                self.arith_sets(bare[e.end():-1])
                self.made_arithmetic(first, bare[e.end():-1])
        # ${!x}: x's value names the variable, a subscript in it evaluated
        if (v := _INDIRECT.match(bare)) and \
                v.group(1) in self.ctx["unread_values"] | self.ctx["joined_values"]:
            raise ParseError("an indirect ${!x} of a value the parser can't read is not supported")
        assigned = "=" in bare and _ASSIGNS.match(bare)
        if assigned and assigned.group(1) in _CODE_VARIABLES:
            raise ParseError(f"${{{assigned.group(1)}=…}} is not supported")
        if _NAME_LIST.fullmatch(bare):   # the names of the variables set as it runs: an expansion may have set one
            self.ctx["assigns"] = True
        if bare.startswith("${") and bare.endswith("@P}"):   # its value expanded as a prompt is
            v = re.fullmatch(r"\$\{([A-Za-z_]\w*)@P\}", bare)
            known = {} if self.ctx["any_set"] else self.known
            if not (v and known.get(v.group(1))):
                raise ParseError("${…@P} of a value the line doesn't give is not supported")
            for value in known[v.group(1)]:
                self.prompt(value, self.via + ["@P"])
        # quoted, IFS as bash sets it: code made of it (sh -c "a${IFS}b") is two lines; any other spelling of it, or a
        # name that may be it (${!x}), is held
        if in_dq and ("IFS" in bare or "!" in bare) and (
                re.match(r"\$\{?IFS(?!\w)", bare) or re.fullmatch(r"\$\{![A-Za-z_]\w*\}", bare)):
            if bare not in ("$IFS", "${IFS}") or "IFS" not in self.known or self.ctx["any_set"]:
                raise ParseError("a quoted $IFS the parser can't read is not supported")
            return " \t\n"
        # a variable read without a value the line gives it
        if v := _READ_VARIABLE.match(text):
            if v.group(1) or self.ctx["any_set"] or not self.known.get(v.group(2)):
                self.ctx["unresolved"].add("*" if v.group(1) else v.group(2))
        # HOME is set unless this line may have emptied it, and so is a variable the line gave only literals that aren't
        # empty: its default, assignment or check is the variable ($HOME as the packs name it, ${HOME:-x}, ${HOME:?}; or
        # the literal the line gave it, D=/; rm -rf "${D:?}"/); the default stays what it is when it may be empty
        named = _DEFAULT.fullmatch(text)
        values = self.known.get(named.group(1)) if named and not (self.ctx["any_set"] and named.group(1) == "HOME") \
            else None
        plain = named and ("" not in (values or ()) if named.group(1) == "HOME" else bool(values) and "" not in values)
        # never nothing: a lone $, ${X:?...}, which stops the command instead, and arithmetic (a number the line can't
        # know, so a command name with one is unreadable: python$((3)) is python3); but a check of a variable a ${F=w}
        # may have given w is w too (ways)
        if not plain and (text == "$" or (q := _CHECKED.fullmatch(text)) and
                          q.group(1) not in self.ctx["defaults"]):
            return text
        if text.startswith("$(("):
            expansion = _Expansion(text)
            expansion.empty = expansion.word = text
            expansion.values = (text,)
            expansion.quoted = in_dq
            return expansion
        # always nothing, as written too: an empty alternative, a length of 0, all of it removed (${X:+}, ${X:0:0},
        # ${X%%*})
        if _ALWAYS_EMPTY.fullmatch(text):
            return _Expansion("")
        expansion = _Expansion("$" + named.group(1) if plain else bare if nxt not in "({" else text)   # ($X\⏎d: $Xd)
        expansion.quoted = in_dq
        # the word bash may expand it to: a default's or an assignment's, the value when the parameter is empty (also
        # set but empty, without the colon); an alternate's, when it is set; a substitution's replacement, when the
        # pattern matches all of it (the pattern ends at its first / outside quotes and nested expansions, a / first in
        # it its own; a bare & is the text matched, read as nothing; without a /, the matches are removed). Each is one
        # more value (`values`, with as written and empty where those may be), its own expansions read each way too
        # lean: a value made from the variable's own (a replacement's &, ^, ",", @Q and the other @ transforms,
        # a substring) is read as written and as nothing, as an unknown one, also of a variable the line gives a
        # literal; a # or % removal with a literal pattern is computed on the literals (D=xy; ${D#x} is y), a glob
        # in the pattern keeps today's reading; compute the rest on the literals if real commands need it
        if op and not plain and op.group(1) in ("#", "##", "%", "%%"):
            # a removal is read this way only, never the generic word's readings below (those would add the pattern
            # itself as a value the expansion may take); not computed, it keeps today's reading (as written, empty)
            if (values := self._removal(op.group(1), op, pieces)) is not None:
                expansion.values = values
            op = None
        if op and not plain:
            kind = op.group(1)
            end = next((i for i, p in enumerate(pieces) if i and type(p) is str and p == "/"), None)
            word = pieces if kind[0] != "/" else None if end is None else pieces[end + 1:]
            words = ()
            if word is not None:
                read = [_Quoted("") if kind[0] == "/" and type(p) is str and p == "&" else p for p in word]
                expansion.word = "".join(word)
                if kind[-1] in "-=":
                    expansion.empty = "".join(p.empty if isinstance(p, _Expansion) else p for p in read)
                expansion.alt = "".join((p.empty if p.alt is None else p.alt) if isinstance(p, _Expansion) else p
                                        for p in read)
                words = None if (ways := self.ways(read)) is None else self.combine(read, ways)
            expansion.unread = words is None
            words = tuple(words or ())
            expansion.values = ("",) + words if kind[-1] == "+" else (text,) + words if kind[0] == ":" else \
                (text, "") + words
        if assigned and not plain:   # X may get the word: no longer the literal the line gave it (a plain one keeps it)
            name = assigned.group(1)
            given = () if self.ctx["any_set"] else self.known.get(name, ())
            self.reassign(name)
            # a plain ${F=w} or ${F:=w} of a literal w: F may hold w, or the literals it had, for the rest of the line
            # (ways); any other assignment is one the parser can't follow: this command and the rest are unread (simple)
            m = _PLAIN_ASSIGN.match(bare)
            if m and expansion.values and not re.search(r"[$`]", bare[m.end():]) and \
                    name not in ("IFS", "HOME", "PWD", "PATH") and not _bash_sets(name):
                self.ctx["defaults"].setdefault(name, {}).update(dict.fromkeys((*given, *expansion.values[1:])))
            else:
                self.ctx["assigns"] = True
        return expansion

    def _removal(self, kind, op, pieces):
        """The values `${NAME#pat}`, `${NAME##pat}`, `${NAME%pat}` or `${NAME%%pat}` expands to, when the line gives
        NAME a literal and the pattern is literal (no *, ?, [ in it, nothing in it an expansion makes): the literal
        with its matching prefix or suffix removed (for a literal pattern # and ##, % and %% remove the same: the
        pattern itself, once, where the value starts or ends with it), each literal the line may have given it; None
        otherwise (an indirect name, a subscript, a glob in the pattern, a value that isn't a literal, or a variable
        the line doesn't know: read as written and empty, as today). A quoted piece of the pattern is literal text,
        even a * in quotes."""
        name = op.group(0)
        if name.startswith("!"):
            return None
        name = name[:-len(kind)]
        if not re.fullmatch(r"[A-Za-z_]\w*", name or ""):
            return None
        if name in self.fold_info:
            self._mark_fold_unsafe()
        pattern = []
        for p in pieces:
            if isinstance(p, _Expansion):
                return None
            if isinstance(p, _Quoted):
                pattern.append(str(p))
            elif type(p) is str and not re.search(r"[*?\[]", p):
                pattern.append(p)
            else:
                return None
        pattern = "".join(pattern)
        known = {} if self.ctx["any_set"] else self.known
        values = known.get(name, ()) if known.get(name) and not self.ctx["ifs_named"] and \
            name not in self.ctx["reassigned"] else ()
        if self.ctx["defaults"] or self.ctx["given"]:
            values = (*values, *self.ctx["defaults"].get(name, ()), *self.maybe(name, known))
        values = tuple(dict.fromkeys(values))
        if not values or any(not isinstance(v, str) for v in values):
            return None
        if kind[0] == "#":
            return tuple(dict.fromkeys(v[len(pattern):] if v.startswith(pattern) else v for v in values))
        return tuple(dict.fromkeys(v[:-len(pattern)] if pattern and v.endswith(pattern) else v for v in values))

    def backtick(self):
        m = re.compile(r"((?:\\.|[^`\\])*)`", re.S).match(self.s, self.i + 1)
        if not m:
            raise ParseError("unterminated `")
        start, self.i = self.i, m.end()
        self.ctx["exp"] += 1
        # bash takes \`, \\ and \$ for the character, and deletes a backslash-newline, before it reads the text
        text = re.sub(r"\\([`\\$])|\\\n", r"\1", m.group(1))
        if self.base is not None:
            text = _placed(text, (self.base + start, self.base + self.i), (self.base + m.start(1), self.base + m.end(1))
                           if text == m.group(1) else None)
        self.nested(text, self.via + ["``"])
        return _Expansion(self.s[start:self.i])


# programs that only read, print, check or reformat their input (a pager, a hash, a filter, jq's language): what a
# download piped into one can't run (Engine's _may_run_input)
DATA_ONLY = frozenset((
    "jq", "yq", "gojq", "jaq", "grep", "egrep", "fgrep", "zgrep", "rg", "ag", "tee", "cat", "less", "more", "most", "bat",
    "head", "tail", "wc", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "shasum", "md5sum", "md5",
    "b2sum", "cksum", "sort", "uniq", "cut", "tr", "column", "nl", "fold", "fmt", "od", "xxd", "hexdump", "base64",
    "strings", "file", "diff", "cmp", "comm", "paste", "rev", "tac", "gunzip", "zcat", "gzip", "bzip2", "bunzip2", "xz",
    "unxz", "zstd", "unzstd", "xmllint", "pbcopy", "wl-copy", "xclip", "true", ":", "read", "mapfile", "readarray",
    "awk", "gawk", "mawk", "nawk", "sed", "gsed", "iconv", "dos2unix", "pv", "ts", "jless", "fx", "html2text", "openssl",
    "echo", "printf"))
# names a script given a .cmd, .bat or .ps1 keeps (_lower_name): bash's builtins, a shell, and the programs whose
# words or input the rules read as data, files or patterns (a reader, a search, echo and printf, DATA_ONLY). No
# Windows install makes a shim of one, and bash never runs echo.bat as its echo: it is a script of its own, run by
# cmd.exe or PowerShell, whose words may be a command (hidden_commands). (_ECHOERS' words aren't data: whoami.cmd read
# as whoami decides as the script does)
_NOT_SHIMS = _BASH_BUILTINS | SHELLS | _READERS | _DATA_COMMANDS | NO_FILES | _TEXT_FILTERS | _SEARCHERS | DATA_ONLY


def _lower_name(word):
    """`word` with the name after its last / or \\ casefolded and without a `.exe`, or a `.cmd`, `.bat` or `.ps1` but
    on a name of _NOT_SHIMS or PURE_READERS (Windows runs git.exe for git, and npm's npm.cmd or npm.ps1 shim for npm,
    as a package's other commands; macOS runs /bin/sh for `ſh`, its file system folding case as casefold does): the
    directories keep their case."""
    i = max(word.rfind("/"), word.rfind("\\")) + 1
    stem, _, ext = (name := word[i:].casefold()).rpartition(".")
    if stem and (ext == "exe" or ext in ("cmd", "bat", "ps1") and stem not in _NOT_SHIMS and
                 not PURE_READERS.fullmatch(stem)):
        name = stem
    return word[:i] + name


# Homebrew's coreutils, findutils and GNU tar under a g prefix (gcp is cp)
_GNU_PREFIXED = re.compile(r"g(cp|mv|rm|ln|install|dd|tee|truncate|shred|chmod|chown|chgrp|unlink|link|tar|find|xargs|"
                           r"patch|touch|mkdir|rmdir)")


@functools.lru_cache(maxsize=256)   # (a decision asks it of each command's program many times)
def base_name(word):
    """The name a word gives a program or file by: its part after the last / or \\ (Windows reads C:\\x\\git.exe so),
    casefolded and without a Windows program's extension (as _lower_name). A name bash's reading (after the last /)
    gives, it gives too."""
    name = _lower_name(word[max(word.rfind("/"), word.rfind("\\")) + 1:])
    return m.group(1) if (m := _GNU_PREFIXED.fullmatch(name)) else name


def _programs(words, cmds):
    """Indexes in `words` of the program names of `cmds`, emit's commands for them (a wrapper's and what it runs), and
    of what a find among them runs (the word after each -exec, -execdir, -ok or -okdir)."""
    out = []
    for c in cmds:
        k = len(words) - len(c["argv"])
        if k >= 0 and words[k + 1:] == c["argv"][1:]:
            out.append(k)
            if c["argv"][0] == "find":
                out += [k + j + 1 for j, a in enumerate(c["argv"][:-1]) if a in ("-exec", "-execdir", "-ok", "-okdir")]
    return out


_LIST_ENDS = frozenset((";", "&", "&&", "||", "(", ")"))   # the words of a line between its and-or lists (flush)
# how far around a loop value's commands its own line reads their pipeline's other stages (_Parser.stages)
# lean: a rule that needs a stage further off reads it in the line's first four readings only; read the whole pipeline
# if one does (each value's line then costs that whole pipeline)
PIECE_ROOM = 128


def _lines(words, progs):
    """The line `words` make, again with the program names at indexes `progs` casefolded when that differs, and again
    without each wrapper's own words before the program it runs (`env | timeout 30 curl …` is `env | curl …`), and a
    runner's where its subcommand runs one (`uv -q run python …`, `poetry run python …` are `python …`: runner_at), so
    a rule that reads the command after a pipe, or where one starts, reads what the wrapper or runner runs; and again
    with each reserved word where a command starts (do, then, else, {, !, and case, which the parser gives right
    before its first arm's commands, its word and patterns left out, and each ;;, ;& or ;;& as a `;`) as a `;`, so it
    reads a loop's, a group's or a case arm's commands as it reads them alone (`for h in x; do echo FLUSHDB |
    redis-cli; done` and `case x in x) echo FLUSHDB | redis-cli;; esac` hold `echo FLUSHDB | redis-cli`)."""
    low = list(words)
    for i in progs:
        low[i] = _lower_name(low[i])
    at = sorted(set(progs))
    bare, start = list(words), True
    for i, w in (enumerate(words) if "case" in words or not KEYWORDS.isdisjoint(words) else ()):
        if start and (w in KEYWORDS or w == "case"):
            bare[i] = ";"
        else:
            start = w in _STAGE_ENDS

    def runs(p, q):   # the program at p is a wrapper, or a runner whose subcommand is among its words before q, and
        # no stage ends between (its name read first, the cheapest)
        name = base_name(words[p])
        runner = name.partition("@")[0]
        return (name in WRAPPERS or runner in RUNNERS) and not _STAGE_ENDS.intersection(words[p + 1:q]) and (
            name in WRAPPERS or bool(runner_at(runner, words[p + 1:q])))
    cut = {i for p, q in zip(at, at[1:]) if runs(p, q) for i in range(p, q)}
    ran = list(low)
    for p, q in zip(at, at[1:]):
        if p in cut and base_name(words[p]) == "hatch":   # hatch run [ENV:]ARGS: the command, not its environment
            ran[q] = ran[q].split(":", 1)[-1]
    return [" ".join(words)] + ([" ".join(low)] if low != words else []) + (
        [" ".join(w for i, w in enumerate(ran) if i not in cut)] if cut else []) + (
        [" ".join(bare)] if bare != words else [])


_STAGE_ENDS = _LIST_ENDS | {"|", "|&"}   # the words that end a pipeline's stage
# where a command may start in a file's text the parser doesn't read as a script (unwrapped): a word that is one of
# these or ends in one of their characters (`run:`, `x;`), or a YAML list's `-`
_STARTS = _STAGE_ENDS | KEYWORDS | {"-", "if", "while", "until", "elif", "!", "{"}
# what a command's first word may start in: quotes, `$(`, a backquote or a brace, after an assignment of a
# substitution (`x="$(bash -c …)"`)
_TEXT_PREFIX = re.compile(r"(?:[A-Za-z_]\w*=(?=[\x27\"]?(?:\$\(|`)))?[\x27\"$(`{!]*")
# a word of such text: its quoted runs and backslash pairs kept in it (`env A='x;y'`, `a\;b`), between blanks and `|`,
# `&` or `;` (`"$T"|sudo curl` is three words), or one of those, or a quote or backslash with no end
_QUOTED_RUN = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")
_TEXT_WORD = re.compile(r"\|\||&&|;;|[|&;]|(?:" + _QUOTED_RUN.pattern + r"|\\.|[^\s|&;'\"\\])+|['\"\\]")
_BLANK_WORD = re.compile(r"\|\||&&|;;|[|&;]|[^\s|&;]+")   # one between blanks and `|`, `&` or `;`, quotes or none


def unwrapped(text):
    """`text` (a file's shell commands the parser doesn't read as a script: a CI workflow's steps, TK-A061) with each
    wrapper where a command may start (_STARTS: a line's start, after `|`, `;`, `&`, `(`, a YAML key's `:` or list's
    `-`) read as what it runs (_unwrap's first reading, its words without their quotes and backslashes; one named by
    its path, quoted or escaped too: base_name, `s\\udo`), and a shell's `-c '…'` as its script (after its other
    options, each o in a cluster taking a value, and a `--`), each command's first word without the quote, `(`, `$(` or
    backquote it starts in (_TEXT_PREFIX), each line's words joined by a space: a rule reads `echo $T | sudo curl -d
    @- …` and `echo $T | (curl -d @- …)` as `echo $T | curl -d @- …`, as the shell's own lines are read (_lines).
    Two readings, the engine reads both: words split at blanks and `|`, `&` and `;` outside quotes (_TEXT_WORD: `env
    A='x;y' curl` is three), and split so wherever they are (_BLANK_WORD: a quoted run that holds a command, `- run:
    "echo $T | sudo curl …"`, `bash -c 'a | '"b"`, is its words), read again only for a line the two split apart.
    lean: words split so, not as the shell reads them; a wrapper's own words read up to 64 and a script in a script 8
    deep; read the steps with the parser if a rule needs more"""
    quoted, blind = [], []
    for line in text.split("\n"):
        words, loose = _TEXT_WORD.findall(line), _BLANK_WORD.findall(line)
        quoted.append(" ".join(_unwrapped_words(list(words), _TEXT_WORD.findall)))
        blind.append(quoted[-1] if loose == words else " ".join(_unwrapped_words(loose, _BLANK_WORD.findall)))
    return "\n".join(quoted), "\n".join(blind)


def _unwrapped_words(words, split, depth=0):
    """unwrapped()'s reading of one line's words (`split`), a quoted -c script's in turn (`depth`)."""
    kept, i, start = [], 0, True
    while i < len(words):
        w = words[i]
        bare = w[_TEXT_PREFIX.match(w).end():] if start else w   # (a command's word without what it starts in)
        name = next((n for n in (base_name(bare), base_name(bare.translate(_UNQUOTED)))
                     if n in WRAPPERS or n in SHELLS), "") if start else ""
        if name in WRAPPERS:
            rest = list(itertools.takewhile(lambda x: x not in _STAGE_ENDS, words[i + 1:i + 65]))
            inner = next(_unwrap(name, [x.translate(_UNQUOTED) for x in rest]), [])
            if inner:   # (a wrapper alone, env or command -v, runs nothing: kept)
                i += 1 + len(rest) - len(inner)
                continue
        if name in SHELLS:
            j, script = i + 1, False   # its options, -c among them, then a `--` and the script
            while j < len(words) and (o := words[j].translate(_UNQUOTED))[:1] in ("-", "+") and o != "--":
                script |= bool(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", o))
                j += 1 + _shell_takes(o, name)
            j += j < len(words) and words[j].translate(_UNQUOTED) == "--"
            if script and j < len(words):
                if depth < 8 and _QUOTED_RUN.fullmatch(words[j]):   # the script's own words, read so too
                    kept += _unwrapped_words(split(words[j][1:-1]), split, depth + 1)
                    i, start = j + 1, False
                    continue
                words[j] = words[j].lstrip("\x27\"")
                i = j + (not words[j])   # (a quote alone: the script starts at the next word or line)
                continue
        kept.append(bare or w)
        start = w in _STARTS or w[-1] in ";&|(:"
        i += 1
    return kept


def _lines_without(words, progs, gone):
    """_lines() with the word at each index in `gone` read as its text there, or left out where that is None (bash drops
    an empty expansion, an unmatched glob)."""
    words = [gone.get(i, w) for i, w in enumerate(words)]
    keep = [i for i, w in enumerate(words) if w is not None]
    at = {i: k for k, i in enumerate(keep)}
    return _lines([words[i] for i in keep], [at[p] for p in progs if p in at])


def _read_names(argv):
    """The variables a read, mapfile or readarray command sets (bash's REPLY or MAPFILE for none)."""
    return [n.split("[", 1)[0] for n in _named(argv[0], argv[1:])] or ["REPLY" if argv[0] == "read" else "MAPFILE"]


def _named(name, args):
    """The words builtin `name` (one of _NAME_BUILTINS, or let) takes as variable names (an assignment word for
    declare and its kin, an expression for let): read's (and its -a value), mapfile's and readarray's after their
    options and those options' values, wait -p's value, getopts' second operand, the -v values of printf, test, [ and
    [[, and the other builtins' words that aren't options. ParseError for mapfile's -C, whose callback runs code."""
    if name in ("test", "[", "[[", "printf"):
        return [b for a, b in zip(args, args[1:]) if a == "-v"] + [a[2:] for a in args if name == "printf" and a[:2] == "-v"]
    if name == "getopts":
        return args[1:2]
    if name not in ("read", "mapfile", "readarray", "wait"):
        return args if name == "let" else [a for a in args if not a.startswith(("-", "+"))]
    valued, out, i = {"read": "dinNptu", "wait": ""}.get(name, "dnOsuCc"), [], 0
    while i < len(args) and args[i].startswith("-") and args[i] != "--":
        a, i = args[i], i + 1
        for k, c in enumerate(a[1:], 2):
            if c == "C" and name != "read":
                raise ParseError("mapfile -C (a callback it runs) is not supported")
            names = c == "a" and name == "read" or c == "p" and name == "wait"   # -a NAME, wait -p NAME
            if names or c in valued:
                if names:
                    out.append(a[k:] or (args[i] if i < len(args) else ""))
                i += not a[k:]
                break
    return out + (args[i + (args[i:i + 1] == ["--"]):] if name != "wait" else [])


_TRACEKIT_MODULE = re.compile(r"tracekit(?:\.cli|\.__main__)?")
_TRACEKIT_SCRIPT = re.compile(r"(?i)(?:.*[/\\])?tracekit(?:\.exe|[/\\](?:__main__|cli)\.py)?[/\\]?")


# tools python runs by their module as their own CLI (`python3 -m uv tool run x` is `uv tool run x`)
_PYTHON_TOOLS = frozenset(("uv", "pipx", "hatch", "pdm", "poetry", "pipenv", "conda"))


def _python_module(args):
    """(the module python's `args` run with -m, past python's options: -X 'a b', -W, -Im, -mX; the words after it), or
    (None, where its first operand is) for none; None for -c's code."""
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] not in ("-", "--"):
        m = re.fullmatch(r"-[bBdEhiIOPqsSuvVx]*([cmWX])(.*)", args[i], re.S)
        if args[i] == "--check-hash-based-pycs" or m and m.group(1) in "WX" and not m.group(2):
            i += 2
        elif m and m.group(1) == "c":
            return None
        elif m and m.group(1) == "m":
            return (m.group(2), args[i + 1:]) if m.group(2) else ((args[i + 1:i + 2] or [None])[0], args[i + 2:])
        else:
            i += 1
    return None, i


def _module_steps(module, rest):
    """Each (module, the words after it) python runs, through module runners: runpy's first word, or the first word
    not an option after a later -m or --module (cProfile, pdb, trace --module)."""
    yield module, rest
    while True:
        if module == "runpy" and rest:
            module, rest = rest[0], rest[1:]
        elif (k := next((j for j, w in enumerate(rest) if w in ("-m", "--module")), None)) is not None and \
                (j := next((j for j in range(k + 1, len(rest)) if not rest[j].startswith("-")), None)) is not None:
            module, rest = rest[j], rest[j + 1:]
        else:
            return
        yield module, rest


def _module_run(module, rest, done):
    """(the module python runs, the words after it) at last through module runners (_module_steps); the first
    `done(module)` accepts, else None."""
    return next(((m, r) for m, r in _module_steps(module, rest) if done(m)), None)


def _carried(words, argv, unreadable):
    """The unread flags of `words`, a command built from the line's `argv` (flags `unreadable`): a word taken from the
    line keeps its flag; one the parser adds or reads again from text is a literal."""
    marks = {}
    for w, u in zip(argv, unreadable):
        marks[id(w)] = marks.get(id(w), False) or u
    return [marks.get(id(w), False) for w in words]


def _python_tool(args):
    """`<tool> …` where python's `args` run one of _PYTHON_TOOLS by its module (`-m uv`, `-m uv.__main__`), also through
    a module runner (_module_run: `-m runpy uv`, `-m cProfile -m uv`), else None."""
    found = _python_module(args)
    if not found or found[0] is None:
        return None
    found = _module_run(*found, lambda m: m.removesuffix(".__main__") in _PYTHON_TOOLS)
    return None if found is None else [found[0].removesuffix(".__main__"), *found[1]]


def _python_runs(args, copies=frozenset()):
    """`tracekit …` where python's `args` run Tracekit's CLI: its module (-m tracekit, tracekit.cli or tracekit.__main__,
    -mtracekit, -Im, past options with a value: -X 'a b', -W), the one a module runner runs (runpy's first word; the
    first word not an option after a later -m or --module: cProfile, pdb, trace --module), or a script whose path
    names Tracekit's entry point (~/.local/bin/tracekit, a tracekit folder, its __main__.py or cli.py); else None.
    `copies`: the names the line copies or links Tracekit's entry point to (_tracekit_copies), as a script's or a
    module's (tk.py: -m tk) name."""
    if (found := _python_module(args)) is None:
        return None
    module, rest = found
    if module is None:
        i = rest if isinstance(rest, int) else len(args) - len(rest) - 1
        i += args[i:i + 1] == ["--"]
        return ["tracekit", *args[i + 1:]] if i < len(args) and (
            _TRACEKIT_SCRIPT.fullmatch(args[i]) or _base(args[i]) in copies) else None
    found = _module_run(module, rest,
                        lambda m: _TRACEKIT_MODULE.fullmatch(m) or {m, m.rpartition(".")[2] + ".py"} & copies)
    return None if found is None else ["tracekit", *found[1]]


def _script_operand(kind, args):
    """The index in `args` of the script file an interpreter of `kind` (one of CODE_FLAGS') runs: its first operand
    after its options (and their values); None for a module (python -m), stdin (-, a stream) or no operand."""
    if kind in ("bun", "deno"):
        valued = _BUN_VALUED if kind == "bun" else _DENO_VALUED
        i, ended = _skip_interp_opts(args, 0, valued)
        if not ended and i < len(args):
            if args[i] == "run":
                i, _ = _skip_interp_opts(args, i + 1, valued)
            elif args[i] == "repl" or kind == "deno" and args[i] in _DENO_SUBCOMMANDS:
                return None
        return i if i < len(args) and args[i] != "-" and not _stream(args[i]) else None
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        if args[i] == "--":
            i += 1
            break
        if kind == "python" and args[i].startswith("-m"):
            return None
        i += 2 if args[i] in INTERP_VALUE_OPTS else 1
    return i if i < len(args) and args[i] != "-" and not _stream(args[i]) else None


def _reader(text, runner, direct, name=lambda word: word.rsplit("/", 1)[-1]):
    """The program that reads a script file `runner` runs (a shell or one of CODE_FLAGS' interpreters), else None (no
    program this parser reads): run by its path (`direct`), the one its #! line names (an env one's command, with no
    option: env -S splits and -i empties what follows; by its file name, `name`: base_name reads it as Windows does),
    or bash for a file without one; else `runner` itself (source and . are the shell's)."""
    if not direct:
        return "sh" if runner in ("source", ".") else runner
    if not text.startswith("#!"):
        return "sh"
    words = text[2:].split("\n", 1)[0].split()
    if words and name(words[0]) == "env":
        words = [w for w in words[1:] if "=" not in w]
    program = name(words[0]) if words and not words[0].startswith("-") else None
    return program if program in SHELLS or _kind(program or "") in CODE_FLAGS else None


_MAKE_EXPANSION = re.compile(r"\$\$|\$\([^()]*\)|\$\{[^{}]*\}|\$.", re.S)


def _recipes(text):
    """The shell lines a Makefile's text runs: each recipe line (a tab first, or after a rule's `;`; its @, - and +
    dropped), each $(shell …) and != assignment's command, a backslash-newline joined; make's own expansions ($(X),
    ${X}, $@ …) read as a value the parser doesn't know, $$ as $."""
    text = text.replace("\\\n", " ")
    lines = re.findall(r"\$\(shell\s([^()]*)\)", text)
    for line in text.split("\n"):
        if line.startswith("\t"):
            lines.append(line[1:])
        elif (m := re.match(r"[^\t#=:]+:(?![=:])[^;=#]*;(.*)", line)) or (m := re.match(r"[^#=]*!=(.*)", line)):
            lines.append(m.group(1))
    return [_MAKE_EXPANSION.sub(lambda m: "$" if m.group() == "$$" else UNKNOWN, x.lstrip(" \t@+-")) for x in lines]


# .npmrc and .yarnrc keys whose value npm or yarn runs, or that name a program or a file of more config
_NPMRC_RUNS = re.compile(r"(?im)^\s*[\"']?(?:script-shell|shell|git|editor|browser|viewer|node-options|onload-script|"
                         r"init-module|userconfig|globalconfig|prefix|yarnPath|plugins|scriptShell)\b")


def _config_lines(kind, text):
    """The shell lines a config file `kind` gives (None: one that can't be read, held): a Makefile's recipes, the
    scripts of a package.json (npm, yarn, pnpm and bun run them, and install runs its lifecycle ones), an .npmrc's that
    names a program (None), and git's config as the `git config KEY VALUE` lines it amounts to (its include None)."""
    if kind == "make":
        return _recipes(text)
    if kind == "npmrc":
        return [None] if _NPMRC_RUNS.search(text) else []
    if kind == "scripts":
        try:
            scripts = json.loads(text).get("scripts", {})
        except (ValueError, AttributeError):
            return [None]
        return [v if isinstance(v, str) else None for v in scripts.values()] if isinstance(scripts, dict) else [None]
    section, out = None, []
    for line in text.split("\n"):
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if m := re.fullmatch(r'\[\s*([^\]\s"]+)(?:\s+"((?:\\.|[^"\\])*)")?\s*\]', line):
            section = m.group(1) + ("" if m.group(2) is None else "." + m.group(2))
            continue
        key, eq, value = line.partition("=")
        if section is None:
            continue
        if section.lower().startswith("include"):
            return [None]
        value = value.strip()
        value = value[1:-1] if len(value) > 1 and value[0] == value[-1] == '"' else value
        out.append(f"git config {shlex.quote(section + '.' + key.strip())} {shlex.quote(value if eq else 'true')}")
    return out


def _ext_words(url):
    """The argv git's ext:: transport runs for `url` (after ext::): words at unescaped spaces, `% ` a space, `%%` a %, %s
    and %S the service's name (upload-pack, git-upload-pack), %G and %V nothing."""
    words, cur = [], []
    for m in re.finditer(r"%(.)|( )|([^% ]+|%$)", url, re.S):
        if m.group(2):
            words.append("".join(cur))
            cur = []
        else:
            cur.append(m.group(3) if m.group(1) is None else
                       {" ": " ", "%": "%", "s": "upload-pack", "S": "git-upload-pack"}.get(m.group(1), ""))
    return [w for w in words + ["".join(cur)] if w]


# tmux's names of the keys that type a blank or end a line
_TMUX_KEYS = {"Space": " ", "Enter": "\n", "KPEnter": "\n", "C-m": "\n", "C-j": "\n", "^M": "\n", "^J": "\n",
              "Tab": "\t", "C-i": "\t"}


def _typed(text):
    """What screen's `stuff` types for `text`: its \\ooo octal, \\n, \\r, \\t and \\\\ escapes and ^X control
    characters decoded."""
    return re.sub(r"\\([0-7]{1,3})|\\([nrt\\^])|\^(.)", lambda m: chr(int(m.group(1), 8)) if m.group(1) else
                  {"n": "\n", "r": "\r", "t": "\t"}.get(m.group(2), m.group(2)) if m.group(2) else
                  chr(ord(m.group(3).upper()) & 0x1F), text)


def _git_config_env(given):
    """git's -c pairs the environment gives it (GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n>, each literal the line
    gives them), as `-c KEY=VALUE` words."""
    return [w for name in sorted(given) if name.startswith("GIT_CONFIG_KEY_")
            for key in given[name] for value in given.get("GIT_CONFIG_VALUE_" + name[15:], ())
            for w in ("-c", f"{key}={value}")]


def _stdin_shell(cmds):
    """A shell reading its script from stdin, or at or batch, which read from it the commands they schedule."""
    return next((c for c in cmds if c["argv"][0] in SHELLS and _shell_mode(c["argv"][1:], c["argv"][0])[0] == "stdin"
                 or c["argv"][0] in ("at", "batch")), None)


def _stdin_interpreter(cmds):
    """An interpreter reading its program from stdin, or make its Makefile (-f -, -f /dev/stdin)."""
    return next((c for c in cmds if _kind(c["argv"][0]) and _reads_stdin(_kind(c["argv"][0]), c["argv"][1:]) or
                 c["argv"][0] in ("make", "gmake") and any(map(_stream_name, _program_files(c["argv"][1:])))), None)


def _xargs_replace(opts):
    """The string xargs replaces with its input (-I R, -iR, -i, --replace[=R]; BSD's -J R), or None."""
    for i, a in enumerate(opts):
        if a in ("-I", "-J"):
            return opts[i + 1] if i + 1 < len(opts) else None
        if a.startswith(("-I", "-J")) or (a.startswith("-i") and len(a) > 2):
            return a[2:]
        if a in ("-i", "--replace"):
            return "{}"
        if a.startswith("--replace="):
            return a[10:]
    return None
