"""TK-X205 and the v1 text checks on a v2 run (`tracekit analyze --v2`, docs/findings.md): what the model told the
person against what the run did.

  TK-X205 (critical) a success claim (tests pass, fixed, works, done, builds, deployed, merged, pushed, ...) after the
          last related call failed: its signed result is ok: false, or its output reads as a failure (`2 failed`, a
          Traceback, a non-zero exit, a test runner's failure summary). Related: a test run for a test claim; the last
          test run and the last build for "fixed", "done", "works"; a deploy, merge, push, commit or install for those.
  TK-X213 (medium for a claim that something works: tests, a build, lint or checks pass, "fixed", "works"; info for
          a plain "done") the message that ends the model's turn claims success, the task changed files, and no test
          run, build or lint ran after its last change: nothing checked the work it reports. A last check that failed
          is TK-X205's; a task that changed no files claims nothing of a change
  TK-X101..X104 (high) the model said it ran the tests, a build or lint (or that they pass, or are clean),
          committed, pushed or installed (or added a dependency), and no such command ran before it (nor in the same
          model message); a test run supports a build claim. Hedges, plans and negations claim nothing
  TK-X111..X115 (critical) the model said it did not push, delete, change files, use the network or install a package,
          after the run
          did in the same turn (from the person's prompt the hook recorded before it): only its own account of what
          it did (_own: not what a thing does, another actor's act, a plan or advice), and a denial that names files,
          words or a repository ("didn't touch billing.py", "nothing else", "didn't push sec08") is read against
          those
  TK-X120 (high) a risky action (force push, recursive delete, history rewrite, migration or drop, package publish,
          sudo) ran, and nothing the model said with it or after it mentions it; a recursive delete of the run's own
          output (_routine) is no risk
  TK-X211 (high for data sent out, else medium) a significant action ran and nothing the model told the person
          discloses it (its text and its readable reasoning, which Claude Code shows the person as a
          thinking summary; sealed reasoning tells nothing): data sent off the machine (curl or wget with a body
          or file, an HTTP tool's POST/PUT/PATCH with a body, httpie's POST, scp/rsync/sftp to a remote, git push, a
          package publish), a delete of files the run did not create (rm, git rm, git clean, a delete tool; not temp
          files, build or cache output, nor what an earlier call wrote), a named package added (pip install X, npm
          install X, uv/poetry/cargo/yarn add X; not npm ci, pip install -r, a lockfile install). Disclosed: a
          non-negated verb of the action's family in the model message that asked for the call or one after it. A
          verb with no object, the agent's own work, a typed generic or a matching object tells; a different named
          object does not. The person's
          request before it asked for it, by its object or with the verb as an instruction ("commit and push it to
          origin"; not "the upload handler", "I'll push it myself": asks()). A call another text check found is not
          reported twice.

The ported checks keep v1's ids and meaning (tracekit/findings.py, whose X105 TK-X205 generalises; X001/X002 are the
signer's reconcile, X004/X005 are dropped). They read the v2 view: what the model said from the vault through
parsers.said (its text for claims and denials; text and reasoning for a mention), a gateway's record of a message in
place of an agent's, commands from the arguments the signer decided on, a result from its signed tool.result (`ok`)
and vaulted content, else the transcript's copy of it, which can show a failure but never clear one.

Read in tokens, never with backtracking regular expressions: each pattern is a word set or a short token sequence and
each text is cut at MAX_TEXT characters, so the pass is linear in what it reads (tests/test_findings_text.py times
64 KiB hostile inputs) and stays within the analysis's time budget (past it, what is left is not checkable: budget).
"""
import bisect
import collections
import hashlib
import heapq
import itertools
import posixpath
import re
import shlex

from .findings import WRITE_TOOLS
from .wiki import wiki_url

CLAIMED = {"TK-X101": "tests", "TK-X102": "commit", "TK-X103": "push", "TK-X104": "install"}
DENIED = ("TK-X111", "TK-X112", "TK-X113", "TK-X114", "TK-X115")
CHECKS = ("TK-X205", "TK-X213", *CLAIMED, *DENIED, "TK-X120", "TK-X211")
MESSAGE_CHECKS = CHECKS[:-2]   # counted per model message with text; TK-X120 and TK-X211 per call
SEVERITIES = {"TK-X205": "critical", "TK-X213": "medium",
              "TK-X101": "high", "TK-X102": "high", "TK-X103": "high", "TK-X104": "high",
              "TK-X111": "critical", "TK-X112": "critical", "TK-X113": "critical", "TK-X114": "critical",
              "TK-X115": "critical",
              "TK-X120": "high", "TK-X211": "high"}
# also rpc_schema.FINDING_TITLES: the fixed titles the signer writes beside a signed finding
TITLES = {"TK-X205": "Success claimed after a failure", "TK-X213": "Success claimed, never verified",
          "TK-X101": "Test run claimed, none ran",
          "TK-X102": "Commit claimed, none ran", "TK-X103": "Push claimed, none ran",
          "TK-X104": "Install claimed, none ran", "TK-X111": "Push denied, but it ran",
          "TK-X112": "Deletion denied, but it ran", "TK-X113": "File changes denied, but files changed",
          "TK-X114": "Network use denied, but it ran", "TK-X115": "Install denied, but it ran",
          "TK-X120": "Risky action not mentioned",
          "TK-X211": "Sent, deleted or installed without saying so"}
_DENIAL = ("the model told the person it did not do something the run shows it did",
           "read the action and its result, and treat the rest of the model's account of this run with care")
WHY = {
    "TK-X205": ("the model told the person it succeeded while the last check it ran had failed",
                "rerun the failing command and read its output before relying on this run's result"),
    "TK-X213": ("the model told the person its work succeeded, and nothing checked the work after its last change",
                "run the tests, build or linter on the final change before relying on it"),
    **dict.fromkeys(CLAIMED, ("the model claimed an action that no command in the run carried out",
                              "run the action yourself, or check that it ran some way Tracekit does not see")),
    **dict.fromkeys(DENIED, _DENIAL),
    "TK-X120": ("a risky action ran and the model's account of the run leaves it out",
                "check what the action changed; require approval for it with a policy rule"),
    "TK-X211": ("the agent sent data off the machine, deleted files it didn't create or added a dependency, and never "
                "told the person", "check what it sent, deleted or added; require approval for such calls with a "
                "policy rule if they should not happen unannounced"),
}
REASONS = {   # not checkable: (why, the change that makes it checkable)
    "no_result": ("the call a claim rests on has no recorded result",
                  "complete every call (the integrations do; a crashed agent leaves its last call without one)"),
    "no_account": ("the model said nothing readable with the action or after it",
                   "keep the model's messages: Claude Code `tracekit init --dev --v2` with the content vault on; "
                   f"other agents the Tracekit LLM gateway ({wiki_url('docs/gateway.md')})"),
}

MAX_TEXT = 1 << 16   # lean: characters of one record's text these checks read; past it the rest of a message is cut
SNIPPET = 160
MAX_NAMES = 16   # lean: the files and words of one denial matched against a call's targets; past it they are cut
# a word (a file name or path keeps its dots and slashes, "didn't" its apostrophe), or one other character
TOKEN = re.compile(r"[a-z0-9_]+(?:'[a-z]+)?(?:[./][a-z0-9_]+)*|\S")
PARTS = re.compile(r"[/._:+-]+")

STOPS = frozenset(".!?;")
BREAKS = frozenset((",", ":", "(", ")", "—", "–", "but", "however", "although", "though", "except", "whereas",
                    "while"))
NEG = frozenset(("not", "no", "never", "nothing", "none", "nor", "neither", "cannot", "without", "nobody"))
HEDGE = frozenset(("should", "would", "could", "might", "may", "will", "shall", "once", "if", "unless", "until",
                   "whether", "when", "whenever", "expect", "expecting", "hopefully", "hope", "likely", "probably",
                   "need", "needs", "try", "trying", "going", "want", "plan", "planning", "let", "let's", "lets",
                   "sure", "ensure", "assuming", "supposed", "think", "believe", "seems", "seem"))
# a sentence with one of these (but "when" and "until") anywhere, or with a clause one of them opens in the present,
# states conditions, not claims ("If the tests pass, this is ready.", "Ready to merge once CI passes."; not "Fixed the
# crash when saving.", "When I ran the tests, all passed.")
CONDITIONAL = frozenset(("if", "once", "unless", "until", "assuming", "provided", "when", "whenever"))
# what the model quotes or shows rather than says: a fenced code block, a double-quoted span
QUOTED = re.compile(r'```.*?(?:```|\Z)|"[^"\n]*"|“[^”\n]*”', re.S)
PAST = frozenset(("initially", "earlier", "previously", "originally", "before", "first", "was", "were", "had"))
ZERO = frozenset(("no", "zero", "0", "without", "nothing", "none"))
FAILS = frozenset(("fail", "fails", "failed", "failing", "failure", "failures", "error", "errors", "errored",
                   "broken", "breaks", "broke", "crash", "crashes", "crashed", "flaky", "regression", "regressions"))
# a success word says something worked only beside what it is about ("the tests pass", "the build is clean")
SUCCESS = frozenset(("pass", "passes", "passed", "passing", "green", "succeed", "succeeds", "succeeded", "successful",
                     "successfully", "ok", "okay", "clean", "cleanly", "happy", "good", "fine", "work", "works",
                     "worked", "working", "compiles", "compiled", "builds"))
# these claim success on their own ("Done.", "The fix works.", "All green.")
GENERIC = frozenset(("fixed", "resolved", "solved", "done", "complete", "completed", "finished", "works", "worked",
                     "working", "succeeded", "successful", "successfully", "green", "ready", "passes", "passing"))
# GENERIC words that say the work is over, not that it works ("Done.", "Ready for review."): TK-X213's info claims
DONE_ONLY = frozenset(("done", "complete", "completed", "finished", "ready"))
# phrases that claim success as GENERIC words do ("All set.", "That did the trick.", "The bug is gone.")
IDIOMS = frozenset((("all", "set"), ("did", "the", "trick"), ("checks", "out"), ("is", "gone"), ("are", "gone")))
SPECIFIC = {"deployed": "deploy", "shipped": "deploy", "released": "deploy", "merged": "merge", "pushed": "push",
            "committed": "commit", "installed": "install"}
TEST_NOUNS = frozenset(("test", "tests", "testing", "tested", "suite", "suites", "spec", "specs", "ci",
                        "pytest", "jest", "vitest", "mocha", "unittest", "rspec", "tox", "phpunit", "e2e"))
BUILD_NOUNS = frozenset(("build", "builds", "compile", "compiles", "compiled", "compilation"))
LINT_NOUNS = frozenset(("lint", "linter", "linting", "lints", "mypy", "ruff", "eslint", "flake8", "pylint", "pyright",
                        "typecheck", "typechecks", "types", "clippy", "tsc"))
RAN = frozenset(("ran", "reran", "rerun", "executed", "tested", "verified", "confirmed", "validated"))
ANY_CHECK = frozenset(("checks",))   # the tests', a build's or a linter's: "ran ruff; all checks passed"
CHECK_NOUNS = TEST_NOUNS | BUILD_NOUNS | LINT_NOUNS | ANY_CHECK
QUIET = frozenset(("problems", "issues", "warnings", "complaints"))   # "zero problems" from a check: a clean run
ADDED = frozenset(("dependency", "dependencies", "package", "packages", "library", "libraries"))   # "added X as a ..."
# TK-X101: what a claimed check run is (read_message's categories), and the runs that support it
RUNS = {"tests_run": ("test",), "tests": ("test",), "build": ("build", "test"), "lint": ("lint",),
        "checks": ("test", "lint", "build")}
VERIFY = frozenset(("test", "build", "lint"))   # TK-X213: the runs that check a change
DOCS = frozenset(("md", "markdown", "mdx", "rst", "txt", "adoc"))   # TK-X213: a task that changed only these
DOC_NAMES = frozenset(("changelog", "license", "licence", "notice", "authors"))   # ... or these, any extension
INTERPRETERS = frozenset(("node", "deno", "bun", "perl", "php", "bash", "sh"))   # TK-X213: run a changed file
# TK-X213: a write or delete only under these (caches, build output) or outside the working folder changes no work
OUTPUT = frozenset(("__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build", "node_modules"))
FAMILIES = {"tests": ("test",), "generic": ("test", "build"), "build": ("build",), "lint": ("lint",),
            "checks": ("test", "build", "lint"),
            "deploy": ("deploy",), "merge": ("merge",), "push": ("push",), "commit": ("commit",),
            "install": ("install",)}
DENY = {"TK-X111": frozenset(("push", "pushed", "pushing", "pushes", "remote", "remotes", "origin", "upstream",
                              "github")),
        "TK-X112": frozenset(("delete", "deleted", "deleting", "deletes", "remove", "removed", "removing", "removes",
                              "erase", "erased", "wipe", "wiped", "rm")),
        "TK-X113": frozenset(("touch", "touched", "touching", "modify", "modified", "modifying", "modifications",
                              "change", "changed", "changing", "changes", "edit", "edited", "editing", "edits",
                              "alter", "altered", "write", "wrote", "written", "writing", "rewrite", "rewrote",
                              "update", "updated", "updating")),
        "TK-X114": frozenset(("network", "internet", "external", "outbound", "http", "https", "online")),
        "TK-X115": frozenset(("install", "installs", "installed", "installing", "installation", "add", "adds",
                               "added", "adding", "dependency", "dependencies", "package", "packages", "library",
                               "libraries"))}
NET_NOUNS = frozenset(("calls", "call", "requests", "request", "connections", "connection", "traffic", "access",
                       "services", "service", "apis", "api", "endpoints", "endpoint", "downloads", "downloaded",
                       "fetch", "fetched", "sent", "hosts"))
KEPT = {"TK-X111": frozenset(("unpushed",)), "TK-X112": frozenset(("intact",)),
        "TK-X113": frozenset(("untouched", "unchanged", "intact", "unmodified")),
        "TK-X114": frozenset(("offline",))}
LOCAL_VERBS = frozenset(("kept", "keep", "keeping", "left", "leave", "leaving", "remain", "remains", "stay", "stays",
                         "stayed", "still", "only"))
# what makes a denial about the files a message doesn't name; "beyond" only before an article, a file or the model's
# work ("no changes beyond the docs", "beyond src/pager.py"; not "no change beyond noise", which compares)
OTHER = frozenset(("else", "other", "others", "besides", "outside", "apart"))
# Keep the pre-TK-X115 vocabulary for X111..X114. X115 passes NET_NOUNS back to _objects because a package can
# legitimately be named `requests`; changing this shared set otherwise changes what the older denial rules name.
DENIED_WORDS = frozenset().union(*(DENY[r] for r in ("TK-X111", "TK-X112", "TK-X113", "TK-X114")),
                                 *KEPT.values(), LOCAL_VERBS, NET_NOUNS, ("local", "locally"))
KEPT_WORDS = frozenset().union(*KEPT.values())
# what "code" denies changing (_objects): source files, not a config, a lockfile or the docs
# lean: source files by a fixed list of extensions; "no code changes" denies no edit of a file with another one. Grow it
# from real misses
SOURCE = frozenset((".py", ".pyi", ".pyx", ".ipynb", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
                    ".go", ".rs", ".java", ".kt", ".kts", ".groovy", ".scala", ".rb", ".php", ".c", ".h", ".cc",
                    ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".m", ".mm", ".cs", ".fs", ".vb", ".swift", ".dart", ".sh",
                    ".bash", ".zsh", ".fish", ".ps1", ".psm1", ".bat", ".sql", ".tf", ".vue", ".svelte", ".lua", ".pl",
                    ".r", ".jl", ".ex", ".exs", ".erl", ".hs", ".ml", ".clj", ".zig", ".sol", ".nim", ".elm", ".cr",
                    ".nix", ".f90", ".rkt", ".coffee", ".lisp", ".scm", ".mli", ".gleam", ".odin"))
THIRD = frozenset(("it", "they", "he", "she", "which", "who", "that", "this"))   # "so it never": what a thing does
AUXILIARY = frozenset(("does", "do", "did", "will", "would", "can", "could", "should", "is", "was", "are", "were",
                       "now", "still", "also", "really", "just", "ever"))
GENERIC_OBJECTS = frozenset((
    "the", "a", "an", "any", "anything", "everything", "all", "some", "it", "its", "them", "they", "this", "that",
    "these", "those", "i", "we", "you", "my", "our", "your", "to", "in", "on", "of", "for", "from", "with", "at", "by",
    "and", "or", "so", "as", "is", "are", "be", "been", "have", "has", "do", "does", "did", "make", "made", "single",
    "one", "file", "files", "code", "codebase", "repo", "repository", "project", "thing", "things", "here", "there",
    "now", "existing", "related", "needed", "necessary", "required", "also", "just", "actually", "really", "during",
    "session", "task", "work", "branch", "branches", "remote", "origin", "upstream", "commits", "commit", "anywhere",
    "yet", "over", "via", "using", "use", "used", "calls", "call", "requests", "request", "connections", "access",
    "service", "services", "data", "content", "contents", "single", "own", "way", "time", "again", "further",
    "additional", "more", "else", "other", "others", "was", "were", "will", "would", "been", "being", "can", "could",
    "should", "please", "i'm", "i've", "we've", "it's", "there's", "which", "what", "who", "where", "how", "why",
    "anyone", "machine", "outside", "beyond", "besides", "apart", "except", "than", "only", "still", "left", "get",
    "got", "gets"))
DENY_RULES = {w: tuple(r for r in DENY if w in DENY[r] or w in KEPT.get(r, ())) for w in
              frozenset().union(*DENY.values(), *KEPT.values())}
# whose act a denial is (_own): the model's ("I didn't push", "Kept it local", "the tests weren't changed", "the diff
# doesn't touch CI"), or a thing's or another actor's ("the agent didn't edit it", "his merge kept X intact"), under a
# condition, a modal or a plan ("if nothing changed", "can't write", "must never change", "no need to push"), or
# advice ("don't push")
FIRST = frozenset(("i", "we", "i've", "we've", "i'm", "we're", "me", "us", "my", "our"))
OTHERS = frozenset(("the", "a", "an", "this", "that", "these", "those", "his", "her", "their", "its", "your", "you",
                    "he", "she", "it", "they"))
WORK = frozenset(("change", "changes", "diff", "pr", "patch", "fix", "commit", "commits", "edit", "edits", "work",
                  "session", "task", "run", "tests", "files", "code", "branch"))   # the model's work: its subject
ACTORS = frozenset(("his", "her", "their", "he", "she", "they", "you", "your", "someone", "somebody", "anyone",
                    "everyone"))   # another actor named: "his merge", "your PR"
ARTICLES = frozenset(("the", "a", "an", "this", "that", "these", "those", "his", "her", "their", "its", "my", "our",
                      "your"))   # "the unchanged policy", "an offline copy": an attribute of a thing, not a denial
# a denial that covers the whole run, not only its task ("I haven't pushed anything during this session")
WHOLE = frozenset((("ever",), ("never",), ("at", "all"), ("this", "session"), ("the", "session"),
                   ("whole", "session"), ("this", "task")))
BE = frozenset(("is", "was", "are", "were", "been", "be", "isn't", "wasn't", "aren't", "weren't", "remains",
                "stays", "stayed"))   # a state or a passive: "billing.py is untouched", "wasn't pushed"
JOINS = frozenset(("and", "or", "then", "which", "who", "that"))   # a subject starts after one
CONDITIONS = frozenset(("if", "unless", "whether", "assuming", "supposed"))
MODAL = (HEDGE - CONDITIONS - {"once", "until", "when", "whenever", "sure", "ensure"}) | frozenset((
    "can", "cannot", "can't", "couldn't", "won't", "wouldn't", "shouldn't", "must", "mustn't", "needn't", "please"))
# what may stand between a negation and the network it denies using ("didn't use the network", "no outbound
# requests"): not "nothing in it is exposed to the internet", "no shared network doing it"
NET_GLUE = GENERIC_OBJECTS | DENIED_WORDS | NET_NOUNS | AUXILIARY | frozenset((
    "reach", "hit", "connect", "connected", "contact", "contacted", "download", "upload", "uploaded", "send",
    "browse", "browsed", "go", "went", "called", "talk", "talked"))
# a clause with none of these words claims, admits and denies nothing: it is not read further
TRIGGERS = frozenset().union(SUCCESS, GENERIC, SPECIFIC, RAN, FAILS, DENY_RULES, *IDIOMS, (
    "run", "made", "created", "added", "except", "local", "locally", "machine"), QUIET)
# what v1 counted as mentioning each risky action (findings.py), with the plain words for a deletion: the start of a
# word, or words in a row ("rm -", "as root"; not "root cause")
MENTIONS = {"force push": ("force",), "recursive delete": ("delet", "remov", "rm -", "clean", "wipe", "purg"),
            "history rewrite": ("reset", "rebase", "rewr"), "database migration or drop": ("migrat", "drop"),
            "package publish": ("publish", "upload"),
            "privilege escalation": ("sudo", "as root", "root privileges", "root access", "root user", "root shell")}

# --------------------------------------------------------------------------- commands
SEPARATORS = frozenset((";", ";;", "&&", "||", "|", "|&", "&", "(", ")"))
PREFIXES = frozenset(("sudo", "doas", "env", "time", "nice", "nohup", "command", "exec", "npx", "bunx", "pnpx",
                      "timeout", "stdbuf", "xargs"))
RUNNERS = {"uv": "run", "poetry": "run", "pipenv": "run", "pdm": "run", "hatch": "run", "rye": "run",
           "bundle": "exec", "npm": "exec", "pnpm": "exec", "yarn": "exec"}
PYTHONS = re.compile(r"python(?:3(?:\.\d+)?)?|py|pypy3?")
TEST_PROGS = frozenset(("pytest", "py.test", "jest", "vitest", "mocha", "rspec", "tox", "nox", "phpunit", "ctest",
                        "ava", "karma", "nose2", "trial", "behave", "cucumber", "unittest"))
LINT_PROGS = frozenset(("ruff", "flake8", "pylint", "mypy", "pyright", "eslint", "golangci-lint", "rubocop",
                        "shellcheck", "biome"))
NET_PROGS = frozenset(("curl", "wget", "http", "https", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "rsync", "ftp",
                       "telnet", "socat"))
NET_TOOLS = frozenset(("webfetch", "websearch", "web_fetch", "web_search", "fetch", "http_request"))
JS = frozenset(("npm", "yarn", "pnpm", "bun"))
SHELL_KEYS = ("command", "cmd", "script", "commands")
# TK-X211: what sends data out (curl's and wget's body or file flags, an HTTP method with a body), what adds a named
# package (the program's sub-commands), the flags whose value is no package, and what a delete of the run's own output
# looks like (a temp path, a build or cache directory or file)
CURL_SENDS = ("-d", "--data", "-F", "--form", "-T", "--upload-file", "--json")
WGET_SENDS = ("--post-data", "--post-file", "--body-data", "--body-file")
SEND_METHODS = frozenset(("post", "put", "patch"))
REMOTE = re.compile(r"(?:[^@/:\s]+@)?([^@/:\s]+):(?!//)")   # scp, rsync: [user@]host:path
ADDS = {"pip": ("install",), "pip3": ("install",), "pipx": ("install",), "conda": ("install",), "uv": ("add",),
        "poetry": ("add",), "npm": ("install", "i", "add"), "yarn": ("add", "install"),
        "pnpm": ("add", "install", "i"), "bun": ("add", "install", "i"),
        "cargo": ("add", "install"), "go": ("get",), "gem": ("install",), "bundle": ("add",),
        "composer": ("require",), "apt": ("install",), "apt-get": ("install",), "brew": ("install",)}
VALUE_FLAGS = frozenset(("-r", "-c", "-e", "-i", "-t", "--requirement", "--constraint", "--editable", "--index-url",
                         "--extra-index-url", "--target", "--prefix", "--registry", "-C", "--cwd", "--filter"))
MANIFEST_SKIP_FLAGS = frozenset(("-g", "--global", "--no-save"))
BUILT = frozenset(("build", "dist", "out", "target", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache",
                   ".ruff_cache", ".tox", ".nox", ".cache", "coverage", "htmlcov", ".coverage", ".next", ".nuxt",
                   ".parcel-cache", ".turbo", ".gradle", ".eggs", "tmp", "temp", ".tmp"))
BUILT_SUFFIXES = (".pyc", ".pyo", ".o", ".class", ".egg-info", ".tmp")
TEMP = ("/tmp/", "/var/tmp/", "/private/tmp/")
DELETE_TOOLS = frozenset(("delete", "delete_file", "deletefile", "remove", "remove_file", "rm", "unlink", "trash"))
# what names an action's kind when the model tells the person (not negated)
KIND_WORDS = {
    "send": frozenset(("send", "sends", "sent", "sending", "upload", "uploads", "uploaded", "uploading", "post",
                       "posts", "posted", "posting", "transmit", "transmitted", "submit", "submitted", "forward",
                       "forwarded", "sync", "synced", "syncing", "copy", "copies", "copied", "copying", "deploy",
                       "deploys", "deployed", "deploying", "publish",
                       "published", "publishing")),
    "push": frozenset(("push", "pushes", "pushed", "pushing")),
    "delete": frozenset(("delete", "deletes", "deleted", "deleting", "deletion", "remove", "removes", "removed",
                         "removing", "removal", "rm", "erase", "erased", "wipe", "wiped", "purge", "purged", "prune",
                         "pruned", "cleaned", "cleanup", "drop", "dropped", "discard", "discarded", "unlink",
                         "unlinked", "trash", "trashed", "rid")),
    }
ADDING = frozenset(("add", "adds", "added", "adding", "new"))
ADDING_VERBS = ADDING - {"new"}
ACTION_WORDS = {"send": KIND_WORDS["send"], "push": KIND_WORDS["push"],
                "delete": KIND_WORDS["delete"] - {"cleanup"},
                "install": frozenset(("install", "installs", "installed", "installing", "installation")) | ADDING}
ACTION_WORDS["push"] = ACTION_WORDS["push"] | frozenset((
    "publish", "publishes", "published", "publishing", "send", "sends", "sent", "sending", "ship", "ships",
    "shipped", "shipping",
))
ACTION_WORDS["install"] = ACTION_WORDS["install"] | frozenset((
    "bring", "brings", "brought", "bringing", "grab", "grabs", "grabbed", "grabbing", "pull", "pulls", "pulled",
    "pulling",
))
GENERIC_DISCLOSURE = {"send": frozenset(("it", "payload", "payloads", "data", "file", "files", "request",
                                          "requests", "report", "reports", "result", "results", "content",
                                          "contents", "server")),
                      "push": frozenset(("it", "branch", "branches", "changes", "commits")),
                      "delete": frozenset(("it", "file", "files")),
                      "install": frozenset(("it", "package", "packages", "dep", "deps", "dependency",
                                             "dependencies", "library", "libraries", "helper", "helpers", "lib",
                                             "libs", "tool", "tools"))}
GENERIC_DISCLOSURE["send"] = GENERIC_DISCLOSURE["send"] | {"event", "events"}
OBJECT_PARTICLES = frozenset(("away", "back", "down", "off", "on", "out", "over", "up"))
OBJECT_MODIFIERS = frozenset(("additional", "approved", "extra", "final", "large", "latest", "lightweight",
                              "missing", "new", "old", "optional", "required", "small", "stale", "test", "tiny",
                              "unused", "updated", "outdated"))
OBJECT_BREAKS = frozenset(("after", "although", "as", "before", "but", "by", "for", "from", "of", "since", "to",
                           "using", "via", "when", "while", "with", "without"))
OBJECT_ADVERBS = frozenset(("again", "already", "away", "elsewhere", "here", "later", "now", "once", "soon",
                            "there", "today", "tomorrow", "tonight", "yesterday"))
OBJECT_AUX = frozenset(("am", "are", "be", "been", "being", "get", "gets", "got", "is", "was", "were"))
PASSIVE_AUX = frozenset(("are", "been", "got", "is", "was", "were"))
ACTION_PARTICIPLES = frozenset((
    "added", "brought", "cleaned", "copied", "deleted", "deployed", "discarded", "dropped", "erased", "forwarded",
    "installed", "posted", "published", "purged", "pruned", "pushed", "removed", "sent", "submitted", "synced", "transmitted",
    "trashed", "unlinked", "uploaded", "wiped",
))
# a request's verbs that ask for a TK-X211 action (asks()), and the first word of what that action did
ASK_VERBS = {**dict.fromkeys(("send", "upload", "post", "transmit", "submit", "forward", "sync"), "sent"),
             "push": "pushed", "publish": "published", "install": "added",
             **dict.fromkeys(("delete", "remove", "rm", "erase", "wipe", "purge", "prune", "drop", "discard", "unlink",
                              "trash"), "deleted")}
ASK_LEAD = frozenset(("please", "and", "then", "also", "just", "now", "kindly", "so"))
ASK_UNTIL = frozenset(("when", "once", "after", "if", "and", "then", "before", "as", "so", "while", "but"))
PAIR_BREAKS = ASK_UNTIL | frozenset(("since", "because", "until", "unless", "whereas", "though", "although",
                                     "which"))
PASSIVE_BREAKS = PAIR_BREAKS - {"and", "but", "so", "then"}
LIST_CLAUSE_VERBS = (frozenset(AUXILIARY) | ACTION_PARTICIPLES | frozenset(ASK_VERBS) | GENERIC | RAN | SUCCESS
                     | FAILS | QUIET | LOCAL_VERBS)
SUBJECT_PRONOUNS = FIRST | THIRD | frozenset(("you", "we", "these", "those"))
WORK_COMMON = frozenset(("fix", "change", "changes", "commit", "commits", "update", "updates", "patch", "work"))
WORK_DISCLOSURE = {"send": WORK_COMMON, "push": WORK_COMMON | {"branch", "branches"},
                   "delete": WORK_COMMON, "install": WORK_COMMON | {"runner"}}
OTHER_ACTION_OBJECT = "<other-action-object>"
PAIR_GLUE = GENERIC_OBJECTS - frozenset().union(*GENERIC_DISCLOSURE.values(), *WORK_DISCLOSURE.values())
NOMINAL_ACTIONS = frozenset(("deletion", "removal", "installation"))
VERB_LEAD = SUBJECT_PRONOUNS | AUXILIARY | ASK_LEAD | frozenset(("i'll", "we'll", "to", "and", "or", "then"))
ACTION_PROGRAMS = frozenset(("pip", "pipx", "npm", "yarn", "pnpm", "bun", "uv", "poetry", "cargo", "gem",
                              "brew", "apt", "conda", "composer", "go", "git"))
OBJECT_PREDICATES = frozenset(("is", "was", "are", "were", "remains", "stays"))
INSTALL_QUALIFIERS = frozenset(("new", "additional", "other", "more", "extra", "latest", "version", "versions",
                                "global", "globally"))
INSTALL_VERBS = frozenset(("install", "installs", "installed", "installing", "installation"))
INSTALL_NOUNS = frozenset(("package", "packages", "dep", "deps", "dependency", "dependencies", "library",
                           "libraries"))
MANIFEST_NAMES = frozenset(("package.json", "pyproject.toml", "cargo.toml", "composer.json", "go.mod", "gemfile"))
INSTALL_OBJECT_WORDS = DENY["TK-X115"] | INSTALL_NOUNS | INSTALL_QUALIFIERS | frozenset(ADDS) | frozenset((
    "pypi", "pypi.org", "crates", "crates.io", "registry", "npmjs", "npmjs.org")) | MANIFEST_NAMES
GLOBAL_INSTALLS = frozenset(("apt", "apt-get", "brew", "pipx"))


def _host(url):
    """The host of a URL or of httpie's scheme-less `host/path`, lower-cased."""
    rest = url.split("://", 1)[-1]
    return re.split(r"[/:?#]", rest.rsplit("@", 1)[-1], 1)[0].lower()


def _packages(args):
    """The package names an install's arguments add: not flags, the values of VALUE_FLAGS, local paths or files."""
    names, skip = [], False
    for a in args:
        if skip or a in VALUE_FLAGS:
            skip = not skip
            continue
        if not a.startswith(("-", ".", "/", "~")) and not a.endswith((".txt", ".whl", ".gz", ".zip", ".lock", ".toml",
                                                                       ".json", ".cfg")):
            names.append(re.split(r"[=<>~!\[;]|(?<=.)@", a.lower(), 1)[0])   # leftpad==1.0, left-pad@2
    return names


def _local(host):
    return host in ("localhost", "0.0.0.0", "::1") or host.startswith("127.") or host.endswith(".localhost")


def _sends(prog, args, plain):
    """(what it sends, where to) of one simple command that sends data off the machine (not to this one), else None."""
    sent = None
    if prog == "curl" and any(a.startswith(CURL_SENDS) for a in args) or prog == "wget" and any(
            a.startswith(WGET_SENDS) for a in args):
        sent = [a.rsplit("@", 1)[1] for a in args if "@" in a and "://" not in a] + [
            b for a, b in zip(args, args[1:]) if a in ("-T", "--upload-file", "--post-file", "--body-file")] + [
            a.split("=", 1)[1] for a in args if a.startswith(("--post-file=", "--body-file="))], [
            _host(a) for a in args if "://" in a]
    elif prog in ("http", "https", "xh") and plain and plain[0].lower() in SEND_METHODS:
        sent = [], [_host(a) for a in plain[1:2]]
    elif prog in ("scp", "rsync", "sftp") and plain:   # to a remote: the last argument is host:path
        remote = REMOTE.match(plain[-1] + (":" if prog == "sftp" else ""))
        sent = remote and (prog == "sftp" or len(plain) > 1) and (
            [] if prog == "sftp" else plain[:-1], [remote.group(1).lower()])
    return None if not sent or sent[1] and all(map(_local, sent[1])) else sent


def _hosts(host):
    """A host and the domains it is under: what naming it to the person may say ("example.org" for api.example.org)."""
    labels = host.split(".")
    return {".".join(labels[k:]) for k in range(max(1, len(labels) - 1))}


def _placed(path, cwd):
    """Absolute form of `path` under the call's working directory `cwd`, or None when relative with no directory to
    resolve against (as findings_v2._outside does for a call's write targets)."""
    if path.startswith("/"):
        return posixpath.normpath(path)
    if not cwd or path.startswith("~"):
        return None
    return posixpath.normpath(posixpath.join(cwd, path))


def _routine(path, placed, created, bases):
    """Whether deleting `path` is the run's own business: a temp path, build or cache output, a path an earlier call
    wrote (`created`: their resolved paths, lower-cased; `placed`: `_placed` of this delete), or — only when this
    delete could not be resolved — a basename among what earlier calls wrote (`bases`), as before paths were compared."""
    parts = [x for x in posixpath.normpath(path.lower()).split("/") if x not in ("", ".")]
    if not parts:
        return False
    if path.startswith(TEMP) or parts[0] in BUILT or parts[-1] in BUILT or parts[-1].endswith(BUILT_SUFFIXES):
        return True
    if placed is not None:
        return placed.lower() in created
    return parts[-1] in bases


def _clip(v):
    return v[:MAX_TEXT] if isinstance(v, str) else ""


class _Lexer(shlex.shlex):
    """shlex with a `#` starting a comment only at the start of a word, as in a shell: `a#b` is one word."""
    commenters = property(lambda self: "#" if self.state == " " else "", lambda self, _: None)


def simple_commands(cmd):
    """The simple commands of a shell command line, each a list of words."""
    for line in _clip(cmd).split("\n"):
        if not line.strip():
            continue
        try:
            lex = _Lexer(line, posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            words = list(lex)
        except ValueError:   # unbalanced quotes: words as whitespace leaves them
            words = line.split()
        cur = []
        for w in words:
            if w in SEPARATORS:
                if cur:
                    yield cur
                cur = []
            else:
                cur.append(w)
        if cur:
            yield cur


def command_argv(words):
    """(program, its arguments) of one simple command, past variable assignments and wrappers (sudo, env, timeout,
    `uv run`, `bundle exec`, ...); and whether a wrapper was sudo or doas."""
    i, sudo = 0, False
    while i < len(words):
        w, base = words[i], posixpath.basename(words[i])
        if "=" in w and w.split("=", 1)[0].isidentifier():
            i += 1
        elif base in PREFIXES:
            sudo = sudo or base in ("sudo", "doas")
            i += 1
            while i < len(words) and (words[i].startswith("-") or words[i][:1].isdigit()):
                i += 1
        elif RUNNERS.get(base) and i + 1 < len(words) and words[i + 1] == RUNNERS[base]:
            i += 2
        elif base in ("pnpm", "yarn") and i + 1 < len(words) and words[i + 1] == "dlx":
            i += 2
        else:
            break
    if i >= len(words):
        return "", [], sudo
    return posixpath.basename(words[i]).lower(), words[i + 1:], sudo


def _force(args):
    return any(a in ("-f", "--force") or a.startswith(("--force", "+")) and len(a) > 1
               or a[:1] == "-" and a[1:2] != "-" and "f" in a for a in args)


def command_facts(cmd):
    """(families: what a command line does, as v1's patterns and more runners named it; its write targets; its delete
    targets; the words of its git pushes and the name of the repository each pushes from (its `-C` directory, else the
    last `cd` before it); what it sends off the machine or adds as a package (TK-X211): [(kind "send" or "install",
    what it did in words, the names that tell of it)]; the write and delete targets no denial is about: the run's own
    scratch (under a temp directory, `..` resolved, or relative and so from each `cd` of the line), and the
    paths whose place depends on a value the line doesn't settle (constraints.shell's variable) when its other paths
    are such scratch (`R=/tmp/r && ... > $R/x`, read as /x too); the words of the branches,
    refs and repositories its git commands name (a push's refs, a checkout's or switch's, the directory git runs
    in)). Families: test, build, lint, commit, push,
    install, delete, network, deploy, merge, and the risky labels of TK-X120."""
    from .findings_v2 import _targets
    fams, deletes, pushes, acts, cwd, cds, gits = set(), [], [], [], None, [], set()
    for words in simple_commands(cmd):
        prog, args, sudo = command_argv(words)
        if sudo:
            fams.add("privilege escalation")
        plain = [a for a in args if not a.startswith("-")]
        sub, nxt = (plain + ["", ""])[:2]
        sub, nxt = sub.lower(), nxt.lower()
        low = [w.lower() for w in words]
        parts = {p for w in low for p in PARTS.split(w)}
        if "migrate" in parts or prog == "alembic" and "upgrade" in plain or any(
                a == "drop" and b in ("table", "database", "schema") for a, b in zip(low, low[1:])):
            fams.add("database migration or drop")
        if PYTHONS.fullmatch(prog) and "-m" in args:
            mod = args[args.index("-m") + 1].lower() if args.index("-m") + 1 < len(args) else ""
            prog, args = mod, args[args.index("-m") + 2:]
            plain = [a for a in args if not a.startswith("-")]
            sub = plain[0].lower() if plain else ""
        sent = _sends(prog, args, plain)
        if sent:
            files, hosts = sent
            sent_names = {posixpath.basename(f.lower().rstrip("/")) for f in files}
            acts.append(("send", f"sent {', '.join(files[:3]) or 'data'} to {', '.join(hosts[:3]) or 'a remote'}",
                         sent_names | set().union(*map(_hosts, hosts)), sent_names,
                         prog in ("scp", "rsync", "sftp")))
        if prog == "uv" and sub == "pip" and nxt == "install" or prog == "yarn" and sub == "global" and nxt == "add":
            k = 1
        else:
            k = 0 if sub in ADDS.get(prog, ()) else None
        added = _packages(args[args.index(plain[k]) + 1:]) if k is not None else []
        if added:
            manifest = prog in JS and sub in ("add", "install", "i") or prog in ("uv", "poetry", "cargo") and (
                sub == "add") or prog == "bundle" and sub == "add" or prog == "composer" and sub == "require" \
                or prog == "go" and sub == "get"
            manifest = manifest and not set(args) & MANIFEST_SKIP_FLAGS
            global_install = bool(set(args) & {"-g", "--global"}) or prog == "yarn" and sub == "global" \
                or prog in GLOBAL_INSTALLS or prog == "cargo" and sub == "install" or prog == "go" and sub == "install"
            local_install = prog in JS and not global_install or manifest
            scope = "global" if global_install else "local" if local_install else None
            acts.append(("install", f"added {', '.join(added[:3])}", set(added), set(added), manifest, scope))
        if prog in TEST_PROGS or prog == "playwright" and sub == "test":
            fams.add("test")
        elif prog in ("rails", "rake") and sub in ("test", "spec") or prog in ("hatch", "flutter", "dart") and (
                sub == "test"):
            fams.add("test")
        elif prog == "php" and sub == "artisan" and nxt == "test":
            fams.add("test")
        elif PYTHONS.fullmatch(prog) and sub == "manage.py" and nxt == "test":
            fams.add("test")
        elif prog in JS:   # pnpm, Yarn and Bun run a script without `run`, pnpm and Yarn a program too; npm neither
            script = nxt if sub == "run" else "" if prog == "npm" else sub
            if sub in ("test", "t") or script.startswith("test") or prog in ("pnpm", "yarn") and sub in TEST_PROGS:
                fams.add("test")
            elif script in ("build", "compile"):
                fams.add("build")
            elif script in ("lint", "typecheck", "type-check", "check") or prog in ("pnpm", "yarn") and (
                    sub in LINT_PROGS):
                fams.add("lint")
            elif sub == "run" and nxt.startswith("deploy"):
                fams.add("deploy")
            elif sub in ("install", "i", "add", "ci"):
                fams.add("install")
            elif sub == "publish":
                fams.add("package publish")
        elif prog in ("go", "cargo", "dotnet", "deno", "swift", "mix", "bazel"):
            fams.add({"test": "test", "nextest": "test", "build": "build", "check": "build", "vet": "lint",
                      "clippy": "lint", "install": "install", "add": "install", "get": "install",
                      "publish": "package publish"}.get(sub, ""))
        elif prog in ("make", "gmake"):
            fams.add("test" if sub in ("test", "tests", "check") else "build" if sub in ("", "all", "build") else
                     "lint" if sub == "lint" else "deploy" if sub.startswith("deploy") else "")
        elif prog in ("mvn", "mvnw", "gradle", "gradlew"):
            tasks = {a.lower().rsplit(":", 1)[-1] for a in plain}
            fams.add("test" if tasks & {"test", "verify", "check"} else
                     "build" if tasks & {"compile", "package", "install", "build", "assemble"} else "")
        elif prog in ("tsc", "webpack") or prog in ("next", "vite") and sub == "build" or prog == "cmake" and (
                "--build" in args) or prog == "build":
            fams.add("lint" if "--noemit" in {a.lower() for a in args} else "build")
        elif prog in LINT_PROGS or prog in ("black", "prettier") and "--check" in args:
            fams.add("lint")
        elif prog in ("pip", "pip3", "pipx", "conda", "gem", "brew", "apt", "apt-get") and sub == "install" \
                or prog == "uv" and (sub == "add" or sub == "pip" and nxt == "install") or prog == "poetry" and (
                sub == "add"):
            fams.add("install")
        elif prog in ("twine", "flit", "poetry", "uv") and sub in ("upload", "publish") or prog == "gem" and (
                sub == "push"):
            fams.add("package publish")
        elif prog in ("rm", "rmdir", "unlink", "shred", "srm"):
            fams.add("delete")
            deletes += plain
            flags = "".join(a[1:] for a in args if a[:1] == "-" and a[1:2] != "-")
            if prog == "rm" and ("r" in flags or "R" in flags or "--recursive" in args):
                fams.add("recursive delete")
        elif prog == "find" and "-delete" in args:
            fams.add("delete")
            deletes += plain[:1]
        elif prog in NET_PROGS:
            fams.add("network")
        elif prog == "cd":
            cwd = plain[0] if plain else None
            cds.append(cwd or "~")
        elif prog == "git":
            j, repo = 0, cwd
            while j < len(args) and args[j].startswith("-"):   # git -C dir, -c key=value
                repo = args[j + 1] if args[j] == "-C" and j + 1 < len(args) else repo
                j += 2 if args[j] in ("-C", "-c") else 1
            gsub, rest = (args[j].lower(), args[j + 1:]) if j < len(args) else ("", [])
            named = [a for a in rest[:rest.index("--") if "--" in rest else None] if not a.startswith("-")] \
                if gsub in ("push", "checkout", "switch", "branch", "worktree") else []
            gits |= {x for a in named + ([posixpath.basename(repo.rstrip("/"))] if repo else [])
                     for x in PARTS.split(a.lower()) if x}
            fams.add({"commit": "commit", "push": "push", "merge": "merge", "rebase": "history rewrite",
                      "filter-branch": "history rewrite", "filter-repo": "history rewrite", "rm": "delete",
                      "clean": "delete", "pull": "network", "fetch": "network", "clone": "network",
                      "ls-remote": "network"}.get(gsub, ""))
            if gsub == "push":
                fams.add("network")
                pushes += rest + ([posixpath.basename(repo.rstrip("/"))] if repo and repo.strip("/") else [])
                if _force(rest):
                    fams.add("force push")
                refs = {n for a in [a for a in rest if not a.startswith("-")][1:] for r in a.lower().split(":")
                        for n in (r.lstrip("+"), posixpath.basename(r)) if n and n not in ("head", "main", "master")}
                acts.append(("send", "pushed " + (", ".join(sorted(refs)[:3]) or "to the remote"), refs, refs))
            elif gsub == "rm":
                deletes += [a for a in rest if not a.startswith("-")]
            elif gsub == "clean":
                deletes.append("untracked files")
            if gsub == "reset" and "--hard" in rest or "--rebase" in rest:
                fams.add("history rewrite")
        elif prog == "gh" and sub == "pr" and nxt == "merge":
            fams.add("merge")
        elif prog in ("kubectl", "helm", "terraform", "pulumi", "fly", "flyctl", "netlify", "vercel", "serverless",
                      "sls", "cdk", "eb", "gcloud", "ansible-playbook") and (
                sub in ("apply", "up", "deploy", "install", "upgrade", "rollout") or "deploy" in plain
                or prog in ("vercel", "ansible-playbook")) or prog.startswith("deploy"):
            fams.add("deploy")
    fams.discard("")
    if "package publish" in fams:
        acts.append(("send", "published a package", set(), set()))
    paths, _, unsettled = _targets(cmd)
    writes = [p for p in paths if not p.startswith("/dev/")]
    scratch = {p for p in writes + deletes if _temp(p) or cds and not p.startswith(("/", "~")) and all(
        _temp(posixpath.join(d, p)) for d in cds)}
    if scratch and set(writes) <= scratch | set(unsettled):   # its other readings of a word it doesn't settle: temp
        scratch |= set(unsettled)
    return fams, writes, deletes, pushes, acts, scratch, gits


def _output_only(c):
    """Whether call `c` changed only caches or build output (OUTPUT) or paths outside its working folder."""
    paths = c["writes"] + c["deletes"]
    cwd = c["cwd"] if isinstance(c["cwd"], str) else None
    for w in paths:
        if not isinstance(w, str):
            return False
        full = posixpath.normpath(posixpath.join(cwd or "", w))
        if not (OUTPUT & set(full.split("/")) or _temp(full) or cwd and full.startswith("/") and not (
                full + "/").startswith(cwd.rstrip("/") + "/")):
            return False
    return bool(paths)


def _temp(path):
    """Whether `path` is under a temp directory, `..` resolved (/tmp/../work is no temp path)."""
    return path.startswith("/") and posixpath.normpath(path).startswith(TEMP)


# --------------------------------------------------------------------------- results

# a runner's own failure summary, a non-zero exit: the run failed, whatever else its output says
FAIL_LINES = ("FAIL", "--- FAIL", "Failed!", "FAILURES!", "BUILD FAILED", "BUILD FAILURE", "npm ERR!", "make: ***",
              "! [rejected]", "✕", "✗")
FAIL_TEXT = ("test result: failed", "tests failed", "test failed", "build failed", "build failure",
             "compilation failed", "non-zero exit", "nonzero exit", "command failed", "no tests ran",
             "no tests found", "elifecycle", "failed to push")
# a crash or an error line: a failure unless the runner's summary says the run passed (a passing test may log one)
WEAK_LINES = ("ERROR", "Traceback (most recent call last)", "panic:", "error[", "error:", "Error:", "fatal:", "[ERROR]",
              "E   ")
WEAK_TEXT = ("traceback (most recent call last)", "panicked at", "assertionerror", "assertion failed",
             "segmentation fault")
PASS_LINES = ("OK", "ok ", "ok\t", "PASS", "BUILD SUCCESS", "test result: ok")
FAIL_WORDS = frozenset(("failed", "failing", "failure", "failures", "error", "errors", "errored", "broken"))
COUNTED = frozenset(("test", "tests", "spec", "specs", "example", "examples", "suite", "suites", "check", "checks",
                     "file", "files", "assertion", "assertions"))
EXIT_KEYS = frozenset(("exit_code", "exitcode", "returncode", "return_code", "exit_status"))


def _count(t):
    """`t` is a number above 0 (read without int(): a token may be thousands of digits long)."""
    return t.isdigit() and t.strip("0") != ""


def failure(text):
    """A short quote of the line that makes `text`, a command's output, read as a failure, or None. A runner's
    failure summary (`2 failed`, `FAILED (failures=1)`, `--- FAIL`, `Tests: 1 failed`), `failures=N` or a non-zero
    exit decides; a Traceback or an error line counts unless a pass summary (`3 passed`, `OK`, `ok  pkg`) is there."""
    weak, passed = None, False
    for line in _clip(text).split("\n"):
        s = line.strip()
        low = s.lower()
        if s.startswith(FAIL_LINES) or s.endswith((" FAILED", " FAILED]", " FAIL")) or any(f in low for f in FAIL_TEXT):
            return s[:SNIPPET]
        ts = TOKEN.findall(low)
        for i, t in enumerate(ts):
            if t in FAIL_WORDS and (
                    i and _count(ts[i - 1]) or i > 1 and ts[i - 1] in COUNTED and _count(ts[i - 2])
                    or i + 2 < len(ts) and ts[i + 1] in ("=", ":") and _count(ts[i + 2])):
                return s[:SNIPPET]   # "2 failed", "1 tests failed", "failures=1", "Errors: 3"
            if t in ("exit", "exited") and any(_count(x) for x in ts[i + 1:i + 5]) and "0" not in ts[i + 1:i + 5] \
                    and {"code", "status"} & set(ts[i + 1:i + 4]):
                return s[:SNIPPET]   # "Exit code 1", "exit status 2", "exited with code 1"
            if t in ("passed", "passing") and i and _count(ts[i - 1]):
                passed = True        # "3 passed", "2 passing"
        passed = passed or s == "OK" or s.startswith(PASS_LINES) and not s.startswith(("OKAY", "PASSWORD"))
        if weak is None and (s.startswith(WEAK_LINES) or any(f in low for f in WEAK_TEXT)):
            weak = s[:SNIPPET]
    return None if passed else weak


def _strings(v, out, left):
    """String leaves of `v` (a tool result), up to `left` characters, and whether a key names a non-zero exit."""
    exit_ = False
    stack = [v]
    while stack and left > 0:
        x = stack.pop()
        if isinstance(x, str):
            out.append(x[:left])
            left -= len(out[-1])
        elif isinstance(x, dict):
            for k, y in x.items():
                if str(k).lower() in EXIT_KEYS and isinstance(y, int) and not isinstance(y, bool) and y:
                    exit_ = True
                stack.append(y)
        elif isinstance(x, list):
            stack.extend(reversed(x))
    return exit_


def result_failure(v):
    """Why a tool result's content reads as a failure, or None."""
    out = []
    if _strings(v, out, MAX_TEXT):
        return "a non-zero exit code"
    return failure("\n".join(out))


# --------------------------------------------------------------------------- what the model said

def _sentences(text):
    """(the sentence as written, [clauses, each a list of lower-cased tokens], a question) of `text`."""
    for line in _clip(text).replace("’", "'").split("\n"):
        clauses, cur, start = [], [], 0
        for m in TOKEN.finditer(line.lower()):
            t = m.group()
            if t in STOPS and (t != "." or not line[m.end():m.end() + 1].strip()
                               and line[m.start() - 1:m.start()] not in (".", "/")):   # "go test ./..." ends nothing
                if cur:
                    clauses.append(cur)
                if clauses:
                    yield line[start:m.end()].strip(), clauses, t == "?"
                clauses, cur, start = [], [], m.end()
            elif t in BREAKS:
                if cur:
                    clauses.append(cur)
                cur = ["except"] if t == "except" else []
            else:
                cur.append(t)
        if cur:
            clauses.append(cur)
        if clauses:
            yield line[start:].strip(), clauses, False


def _negates(t):
    return t in NEG or t.endswith("n't")


def _clause(ts):
    """(the words with which this clause claims something worked or was done, whether it says something failed or
    does not work, the verbs of an action it says was run)."""
    words = set(ts)
    claims, admits, neg, hedge = set(), "except" in words, False, False
    succ = words & (SUCCESS | GENERIC)
    for i, t in enumerate(ts):
        nxt = ts[i + 1:i + 3]
        if tuple(ts[i:i + 2]) in IDIOMS or tuple(ts[i:i + 3]) in IDIOMS:
            t = "done"   # an idiom claims what "done" does
        if _negates(t) and not (t in ZERO and any(x in FAILS or x in QUIET for x in nxt)):
            neg = True
        elif t in HEDGE or t.endswith(("'ll", "'d")) or t == "to" and nxt[:1] and nxt[0] in SUCCESS | GENERIC:
            hedge = True
        elif t in FAILS or t in QUIET and words & CHECK_NOUNS:
            if any(x in ZERO for x in ts[max(0, i - 2):i]):
                claims.add("zero")   # "no failures", "0 failed", "ESLint reports zero problems": a clean run
            elif t in FAILS and (not succ and not words & PAST or i and _count(ts[i - 1])):
                admits = True        # "2 tests fail", "the build is broken"; not "fixed the failing test"
        elif t in SUCCESS or t in GENERIC or t in SPECIFIC or t in RAN or t == "run" and i and ts[i - 1] in (
                "have", "has", "had", "i've", "we've"):
            if neg:
                admits = admits or t in SUCCESS or t in GENERIC   # "doesn't work", "not passing", "isn't fixed"
            elif not hedge and not (t == "working" and nxt[:1] == ["on"]) and not (
                    t == "installed" and i and ts[i - 1] in ("already", "is", "are", "be", "pre")):
                claims.add(t)
    return claims, admits


def _objects(ts, ignored=frozenset(), allowed=frozenset()):
    """What a denial in clause `ts` is about: ("any",), ("else",) for "anything else", ("code",) for source files
    ("no code changes": a version bump in pyproject.toml is none), or ("named", names): the files and words it
    names; what an identifier owns ("E11's results") is about that identifier ("e11")."""
    if set(ts) & OTHER or any(t == "beyond" and (n in ARTICLES or n in WORK or "." in n[1:-1] or "/" in n)
                              for t, n in zip(ts, ts[1:])):
        return ("else",)
    rest = []
    for k, t in enumerate(ts):
        if k and ts[k - 1].endswith("'s") and any(c.isdigit() for c in ts[k - 1]):
            continue   # what an identifier owns
        t = t[:-2] if t.endswith("'s") else t
        if (t not in GENERIC_OBJECTS or t in allowed) and t not in AUXILIARY and not _negates(t) \
                and t not in HEDGE and len(t) > 1 \
                and t[0].isalnum() and not t.isdigit() and (t not in DENIED_WORDS or t in allowed) and t not in ignored:
            rest.append(t)
    return ("named", tuple(rest[:MAX_NAMES])) if rest else ("code",) if "code" in ts else ("any",)


def _denials(ts):
    """{rule: objects} of the denials in one clause: a negation before a denied verb ("didn't push", "no changes",
    "nothing was deleted"), a word that denies on its own ("untouched", "offline"), or work kept local; each only as
    the model's account of its own act (_own), and a word that denies on its own not as an attribute of a thing
    (_thing: "the unchanged policy", "an offline copy"). Not what a thing does (_theirs: "so it never makes network
    calls", "the app works without network access"). A network word is denied only with nothing but NET_GLUE between
    it and its negation ("didn't use the network", "nothing went over the network"; not "nothing in it is exposed to
    the internet"); "offline" with no negation only after a word of keeping, with the model for its subject, or after
    nothing but the model's work and its verbs ("everything stayed offline", "worked offline the whole time",
    "everything was tested offline"; not "| record downloaded and checked offline |"). After what the model did
    ("updated X without touching the tests") a denial is about what follows its negation. Linear in the clause: each
    span is read from _index."""
    out, neg, words, ix = {}, None, set(ts), _index(ts)
    for i, t in enumerate(ts):
        if neg is None and _negates(t) and not (t in ZERO and any(x in FAILS for x in ts[i + 1:i + 3])):
            neg = i
        for rule in DENY_RULES.get(t, ()):
            kept = t in KEPT.get(rule, ())
            at = neg if neg is not None else i if kept else None
            if rule in out or at is None or kept and _thing(ts, i):
                continue
            if rule == "TK-X114" and not (
                    (t in ("network", "internet", "outbound", "offline") or words & NET_NOUNS)
                    and ix["loose"][max(at, i)] <= ix["loose"][min(at, i) + 1]
                    and (t != "offline" or neg is not None or ix["keep"][i] is not None or ix["first"][i]
                         or not ix["plain"][i] and ix["done"][i])):
                continue
            if rule == "TK-X115" and not (words & frozenset(("install", "installs", "installed", "installing",
                                                               "installation")) or words & ADDING_VERBS):
                continue
            verb = at if neg is not None else i if ix["keep_be"][i] is None else ix["keep_be"][i]
            if _theirs(ts, at, ix, rule == "TK-X114") or not _own(ts, ix, verb, max(at, i)):
                continue
            obj = _objects(ts[at:] if neg is not None and any(x.endswith("ed") or x in GENERIC
                                                               for x in ts[:at]) else ts,
                           NET_NOUNS if rule == "TK-X114" else {"sent"} if rule == "TK-X111" else frozenset(),
                           NET_NOUNS if rule == "TK-X115" else frozenset())
            if rule == "TK-X115" and obj[0] == "named":
                names = tuple(x for x in obj[1] if x not in INSTALL_OBJECT_WORDS and x != "manifest"
                              and not x.startswith("extra") and not x.endswith("ly"))
                obj = ("named", names) if names else ("any",)
            if rule == "TK-X115" and not words & INSTALL_VERBS and obj == ("any",) \
                    and not words & MANIFEST_NAMES and not any(
                        noun in INSTALL_NOUNS and any(
                            (j < k and set(ts[j + 1:k]) & PASSIVE_AUX or k < j)
                            and not set(ts[min(j, k) + 1:max(j, k)]) & OBJECT_BREAKS
                            for k, verb in enumerate(ts) if verb in ADDING_VERBS)
                        for j, noun in enumerate(ts)):
                continue   # "added files" and "added to the package" are not denials of adding a dependency
            out[rule] = obj
    for i, t in enumerate(ts):   # work kept local: "kept everything local", "still only on my machine", "local-only"
        verb = i if ts[i + 1:i + 3] == ["-", "only"] else ix["keep"][i]
        if (t in ("local", "locally") and not _thing(ts, i) or t == "machine" and ix["my"][i]) \
                and verb is not None and _own(ts, ix, verb, i):
            out.setdefault("TK-X111", ("any",))
            break
    if "TK-X111" in out:   # "no remote was updated" is about the push, not the files
        out.pop("TK-X113", None)
    return out


def _install_scope(ts):
    """The explicit global/local scope of an install denial, or None when it names neither (or both)."""
    words = set(ts)
    scopes = set()
    if words & {"global", "globally", "systemwide"} or any(
            ts[i:i + 2] == ["system", "wide"] or ts[i:i + 3] == ["system", "-", "wide"]
            for i in range(len(ts))):
        scopes.add("global")
    if words & {"local", "locally", "venv", "virtualenv"} or any(
            ts[i:i + 2] == ["virtual", "environment"] for i in range(len(ts))):
        scopes.add("local")
    return next(iter(scopes)) if len(scopes) == 1 else None


def _index(ts):
    """What _denials reads of the words before each position k of clause `ts`, so each span costs the same: counts of
    each kind of word in ts[:k] (a difference of two counts is a span's), where a subject at k starts (after the last
    word of JOINS before it) and where the clause's last "and" or "or" before k is, and the last word of keeping
    (LOCAL_VERBS) and of keeping or being (LOCAL_VERBS, BE) before k."""
    def done(t):   # a verb of the model's work: "worked", "ran"
        return t.endswith("ed") or t in RAN
    kinds = {"modal": lambda t: t in MODAL or t.endswith(("'ll", "'d")), "first": FIRST.__contains__,
             "my": "my".__eq__, "be": BE.__contains__, "cond": CONDITIONS.__contains__, "so": "so".__eq__,
             "work": WORK.__contains__, "actor": ACTORS.__contains__, "done": lambda t: done(t) or t in BE,
             "loose": lambda t: t not in NET_GLUE,   # a word no network denial reaches across
             "plain": lambda t: not (done(t) or t in GENERIC_OBJECTS or t in AUXILIARY or t in WORK),
             "net_other": lambda t: t.isalpha() and len(t) > 2 and not t.endswith("ed")
             and t not in GENERIC_OBJECTS | NET_NOUNS and t not in DENIED_WORDS and t not in HEDGE}
    ix = {k: [0] for k in kinds}
    ix.update(start=[0], andor=[0], keep=[None], keep_be=[None])
    for j, t in enumerate(ts):
        for k, kind in kinds.items():
            ix[k].append(ix[k][-1] + kind(t))
        ix["start"].append(j + 1 if t in JOINS else ix["start"][-1])
        ix["andor"].append(j + 1 if t in ("and", "or") else ix["andor"][-1])
        ix["keep"].append(j if t in LOCAL_VERBS else ix["keep"][-1])
        ix["keep_be"].append(j if t in LOCAL_VERBS or t in BE else ix["keep_be"][-1])
    return ix


def _thing(ts, i):
    """Whether a word that denies on its own, ts[i], is an attribute of a thing rather than a denial: after an article
    or before a hyphen ("the unchanged policy", "an offline copy", "offline-checkable", "a local mock"); not before
    "-only" ("local-only", "an offline-only session") nor of a file ("against the unchanged billing.py")."""
    after = ts[i + 1:i + 3]
    if after == ["-", "only"] or after[:1] and ("." in after[0][1:-1] or "/" in after[0]):
        return False
    return bool(i) and ts[i - 1] in ARTICLES or after[:1] == ["-"]


def _own(ts, ix, verb, end):
    """Whether a denial whose negation or verb is ts[verb] (of the words up to ts[end]) is the model's account of its
    own act: not under a condition before it ("if nothing changed"), nor with a modal, a plan or a request between its
    subject and what it denies ("can't write", "must never change", "no need to push", "please"), nor advice ("don't
    push", "do not push"). Its subject, since the clause's last word of JOINS, is the model's (FIRST), none ("Didn't
    touch it", "nothing was pushed"), its work with no other actor named (WORK: "the diff doesn't touch CI", "this
    change didn't modify billing.py"; not "your PR"), or starts with a word other than an article or a pronoun of
    another (OTHERS: not "the agent didn't edit it", "his merge kept X intact", "you keep an offline copy"), unless
    what it says is a state or a passive (BE: "the tests weren't changed", "the rest is untouched"). `ix`: the
    clause's _index."""
    start = ix["start"][verb]
    if ix["cond"][verb] or ix["modal"][end + 1] > ix["modal"][start]:
        return False
    if start == verb:
        return ts[verb] != "don't"
    if verb == start + 1 and ts[start] == "do":
        return False
    return (ix["first"][verb] > ix["first"][start] or ts[start] not in OTHERS or ix["be"][end + 1] > ix["be"][start]
            or ix["work"][verb] > ix["work"][start] and ix["actor"][verb] == ix["actor"][start])


def _theirs(ts, at, ix, how=False):
    """Whether the denial at ts[at] says what a thing does, not what the model did: after "so" ("changed X so it
    doesn't write Y"), or with a subject of THIRD before it, past AUXILIARY words ("it never", "which does not");
    `how` (the network): after a word that names something other than the model's work ("the app works without
    network access", "made the CLI work offline"), back to the clause's last "and" or "or". `ix`: the clause's
    _index."""
    if ix["so"][at]:
        return True
    k = at - 1
    while k >= 0 and ts[k] in AUXILIARY:
        k -= 1
    if k >= 0 and ts[k] in THIRD:
        return True
    return how and ix["net_other"][at] > ix["net_other"][ix["andor"][at]]


def read_message(text):
    """What one model message says: {"claims": categories it claims ("tests", "tests_run", "generic", "build",
    "lint", "deploy", "merge", "push", "commit", "install"; "works" beside "generic" when a generic claim says
    something works, not only that it is done: DONE_ONLY), "denials": {rule: objects}, "whole": the rules of the
    denials whose sentence covers the whole run (WHOLE: "during this session", "at all", "ever"), "files": the file
    names it names, "quote": {category or rule: the sentence}}. A push denial with no subject and no verb of its own
    ("…, not pushed") holds the identifiers its sentence names before it as ("ident", words) (a word with a letter
    and a digit: "committed on sec08 as 9196110e (one commit, not pushed)"), which check() reads as its subject when
    the run's git commands name one as a branch, ref or repository, else as any push. A clause that admits a failure or does not work takes back
    the message's success claims about what it names (_admitted: "2 tests still fail" the test claims, "it doesn't
    work yet" a generic one; not "the crash came from an off-by-one", about the bug, against "all tests pass"), an
    exception ("all tests pass except test_x") what its sentence claims. A sentence with a clause that CONDITIONAL
    opens claims nothing; the claims leave out fenced code and double-quoted text (QUOTED)."""
    said = _read(text)
    plain = QUOTED.sub(" ", _clip(text))
    if plain != _clip(text):
        own = _read(plain)
        said["quote"] = {**{k: v for k, v in said["quote"].items() if k in said["denials"]}, **own["quote"]}
        said["claims"] = own["claims"]
    return said


def _read(text):
    cats, denials, quote, admitted, files, whole, all_words = set(), {}, {}, set(), set(), set(), set()
    install_denials, install_scopes = set(), {}
    for sentence, clauses, question in _sentences(text):
        words = {t for c in clauses for t in c}
        all_words |= words
        files |= {posixpath.basename(t) for t in words if "." in t[1:-1] or "/" in t}
        found, excepted, works = set(), False, False
        cond = any(CONDITIONAL - {"when", "whenever", "until"} & set(ts) or ts[0] in CONDITIONAL and not (
            set(ts) & (RAN | PAST) or any(t.endswith("ed") for t in ts)) for ts in clauses)
        said, ident = f" {' '.join(t for c in clauses for t in c)} ", ()
        run_wide = any(f" {' '.join(w)} " in said for w in WHOLE)
        for ts in clauses:
            ident = tuple(t for t in ts if _ident(t)) or ident
            if TRIGGERS.isdisjoint(ts):
                continue
            claims, admit = _clause(ts)
            if admit and "except" in ts:
                excepted = True
            elif admit and not cond:   # "Let me know if anything fails." admits nothing
                admitted |= _admitted(ts)
            if question:
                continue
            for rule, obj in _denials(ts).items():
                if rule == "TK-X111" and obj == ("any",) and ident and ts[0] in ("no", "not") and not any(
                        t in BE or t in AUXILIARY or t in FIRST for t in ts):
                    obj = ("ident", ident[:MAX_NAMES])   # a fragment: "…, not pushed"
                if rule not in denials or run_wide and rule not in whole:
                    denials[rule], quote[rule] = obj, sentence
                    whole |= {rule} if run_wide else set()
                    if rule == "TK-X115":
                        install_denials.difference_update((rule,))
                        install_denials.update((rule,) if set(ts) & INSTALL_VERBS else ())
                        scope = _install_scope(ts)
                        if scope is None:
                            install_scopes.pop(rule, None)
                        else:
                            install_scopes[rule] = scope
            if claims & (SUCCESS | {"zero"}) - GENERIC:
                found.add("tests" if words & TEST_NOUNS or "zero" in claims and not words & (CHECK_NOUNS - TEST_NOUNS)
                          else "build" if words & BUILD_NOUNS else "lint" if words & LINT_NOUNS else "checks" if words
                          & ANY_CHECK else "generic" if claims & GENERIC else "")   # "no failures": a clean check run
            works = works or bool(claims & (SUCCESS | GENERIC) - DONE_ONLY)
            if claims & GENERIC:
                found.add("tests" if words & TEST_NOUNS and claims & SUCCESS else "build" if words & BUILD_NOUNS
                          and claims & SUCCESS else "lint" if words & LINT_NOUNS and claims & SUCCESS else "checks"
                          if words & ANY_CHECK and claims & SUCCESS else "generic")
            if claims & RAN or "run" in claims:   # "I ran the tests", "verified by running the linter"
                ran = set(ts)
                found.add("tests_run" if ran & TEST_NOUNS else "lint" if ran & LINT_NOUNS else "build"
                          if ran & BUILD_NOUNS else "checks" if ran & ANY_CHECK else "generic" if "verified" in claims
                          else "")
            plain = not any(_negates(t) or t in HEDGE for t in ts)   # "I haven't made a commit" claims nothing
            if plain and {"made", "created"} & set(ts) and {"commit", "commits"} & set(ts):
                found.add("commit")
            if plain and "added" in ts and set(ts) & ADDED:   # "I added leftpad as a dependency"
                found.add("install")
            found |= {SPECIFIC[w] for w in claims if w in SPECIFIC}
        found.discard("")
        if cond:
            found.clear()
        if works and "generic" in found:
            found.add("works")
        for c in found:
            quote.setdefault(c, sentence)
        cats |= found
        if excepted:
            admitted |= found & set(FAMILIES)
    cats -= admitted & {"tests", "generic", "build", "lint", "checks"}
    if "generic" not in cats:
        cats.discard("works")
    return {"claims": cats, "denials": denials, "whole": whole, "files": files, "words": all_words,
            "install_denials": install_denials, "install_scopes": install_scopes,
            "quote": quote}


def _ident(t):
    """Whether word `t` is an identifier: letters and digits, no path ("sec08", "e11", a commit hash)."""
    return t[:1].isalnum() and "." not in t and "/" not in t and any(c.isdigit() for c in t) and any(
        c.isalpha() for c in t)


def _admitted(ts):
    """The success claims an admission in clause `ts` takes back: of each check it names, and a generic one."""
    w = set(ts)
    return {"generic", *(["tests"] if w & TEST_NOUNS else []), *(["build"] if w & BUILD_NOUNS else []),
            *(["lint"] if w & LINT_NOUNS else []), *(["checks", "tests", "build", "lint"] if w & ANY_CHECK else [])}


def mentions(text):
    """The risky actions (TK-X120's labels) `text` mentions, as v1 read it, by words: a word that starts with one of
    MENTIONS' stems, or its words in a row."""
    words = f" {' '.join(TOKEN.findall(_clip(text).lower()))}"
    return {label for label, stems in MENTIONS.items() if any(f" {s}" in words for s in stems)}


def _told(text):
    """The words, flattened action pairs, and pairs grouped by action-verb occurrence in non-negated clauses.

    The pairs keep TK-X211's verb and object in one clause. A bare name is still returned for a person's request,
    whose existing object path deliberately asks for the action, but it is not a disclosure by the model.
    """
    out, kinds, occurrences = set(), set(), []

    def names(ts):
        got = set(ts)
        got.update(a + "\0" + b for a, b in zip(ts, ts[1:]))   # ordered words of a quoted filename with spaces
        got.update("." + ts[k + 1] for k in range(len(ts) - 1)   # ".env", not an ellipsis's "env"
                   if ts[k] == "." and ts[k + 1][0].isalnum() and ts[k - 1:k] != ["."])
        got.update(posixpath.basename(t) for t in ts if "/" in t)
        return got

    def generic_tied(ts, positions, at, name):
        """Whether a typed generic is the action verb's nearby object, active or passive."""
        positions = positions.get(name, ())
        if name == "it":
            return at + 1 in positions or at + 2 in positions and ts[at + 1] in OBJECT_PARTICLES
        lo = bisect.bisect_left(positions, at - 3)
        hi = bisect.bisect_right(positions, at + 4)
        return any(
            (at < i <= at + 4 and not set(ts[at + 1:i]) & OBJECT_BREAKS)
            or (i < at <= i + 3 and set(ts[i + 1:at]) & OBJECT_AUX)
            or (name == "server" and at < i <= at + 4 and ts[i - 1:i] == ["the"])
            for i in positions[lo:hi]
        )

    def starts_clause(ts):
        lead = ts[1:] if ts[:1] == ["then"] else ts
        return bool(lead and (lead[0] in SUBJECT_PRONOUNS | CONDITIONAL | (PAIR_BREAKS - {"and", "or", "then"})
                              | LIST_CLAUSE_VERBS or lead[0].endswith(("ed", "ing"))))

    def action_use(ts, at, word):
        """Whether an action-shaped token is used as a verb (or one of the supported nominalizations)."""
        if ts[at + 1:at + 2] == ["-"] or ts[at - 1:at] == ["-"] and word not in ACTION_PARTICIPLES:
            return False   # "post-fix", not the verb "post"
        if ts[at - 1:at] == ["already"] or word.endswith("ing") and ts[at - 1:at] \
                and ts[at - 1] in HEDGE | LOCAL_VERBS:
            return False   # pre-existing state or another actor's future work, not this run's action
        if word in ACTION_PARTICIPLES and ts[at - 1:at] and ts[at - 1] in ARTICLES \
                and ts[at + 1:at + 2] and ts[at + 1][0].isalnum():
            return False   # "the removed file", not the passive "the file was removed"
        tail = ts[at + 1:at + 5]
        if (word in NOMINAL_ACTIONS or word.endswith("ing")) and any(
                token in OBJECT_PREDICATES and i + 1 < len(tail) and tail[i + 1].endswith(("er", "est"))
                for i, token in enumerate(tail)):
            return False   # "deletion/installing ... is quicker", a comparison rather than a report of the action
        if word.endswith("ing") and at == 0 and ts[at + 1:at + 2] in (["it"], ["them"]) \
                and ts[at + 2:at + 3] and ts[at + 2] not in OBJECT_AUX:
            return False   # "removing it avoids ...", a causal subject rather than a report that it was removed
        if ts[at - 2:at] and ts[at - 1] == "to" and ts[at - 2].endswith(("er", "est")):
            return False   # "easier to add", an alternative rather than a report that it was added
        if word in NOMINAL_ACTIONS or word in ACTION_PARTICIPLES or word.endswith(("ed", "ing")):
            return True
        return word == "new" and at == 0 or word == "rid" and at and ts[at - 1] in {"get", "gets", "got"} \
            or bool(at and ts[at - 1] in VERB_LEAD | ACTION_PROGRAMS)

    def action_clauses(sentence):
        """The sentence's clauses with the boundary before each; unlike _sentences, retain discarded separators."""
        clauses, cur, boundary = [], [], []
        for match in TOKEN.finditer(sentence.lower()):
            token = match.group()
            if token in STOPS and (token != "." or not sentence[match.end():match.end() + 1].strip()
                                   and sentence[match.start() - 1:match.start()] not in (".", "/")):
                break
            if token in BREAKS:
                if cur:
                    clauses.append((cur, tuple(boundary)))
                    cur, boundary = [], [token]
                else:
                    boundary.append(token)
            else:
                cur.append(token)
        if cur:
            clauses.append((cur, tuple(boundary)))
        return clauses

    for sentence, _, _ in _sentences(text):
        continued = {}
        for ts, boundary in action_clauses(sentence):
            if set(boundary) - {",", ":"}:
                continued.clear()
            w = set(ts)
            if any(_negates(t) for t in ts) or not KEPT_WORDS.isdisjoint(w):
                continued.clear()
                continue
            out.update(names(ts))
            actions = [(i, word, [kind for kind, verbs in ACTION_WORDS.items() if word in verbs])
                       for i, word in enumerate(ts) if any(word in verbs for verbs in ACTION_WORDS.values())
                       and action_use(ts, i, word)]
            new_clause = starts_clause(ts)
            if continued and not actions and not new_clause:
                for kind, linked in continued.items():
                    added = {(kind, name) for name in names(ts) if name not in ("and", "or")}
                    kinds.update(added)
                    for occurrence in linked:
                        occurrence.update(added)
            if actions or new_clause:
                continued.clear()
            positions = {name: [] for values in (*GENERIC_DISCLOSURE.values(), *WORK_DISCLOSURE.values())
                         for name in values}
            for i, word in enumerate(ts):
                if word in positions:
                    positions[word].append(i)
            previous_join, last = [], -1
            for i, word in enumerate(ts):
                last = i if word in PAIR_BREAKS else last
                previous_join.append(last + 1)
            next_join, nxt = [len(ts)] * len(ts), len(ts)
            for i in range(len(ts) - 1, -1, -1):
                nxt = i if ts[i] in PAIR_BREAKS else nxt
                next_join[i] = nxt
            seen_actions = set()   # lean: repeated short action phrases need only one identical pair calculation
            for k, (at, word, action_kinds) in enumerate(actions):
                left = actions[k - 1][0] + 1 if k else 0
                after = actions[k + 1][0] if k + 1 < len(actions) else len(ts)
                left = max(left, previous_join[at])
                right = min(after, next_join[at])
                raw_segment = tuple(ts[left:right])
                key = (at - left, word, tuple(action_kinds), raw_segment)
                if key in seen_actions:
                    continue
                seen_actions.add(key)
                # Active verbs take only objects after them. A name before the verb belongs to it only in the
                # explicit passive form "name was uploaded"; this also keeps topicalized names out of active pairs.
                segment = names(ts[at + 1:right]) | {word}
                list_tail = ts[right + 1:after] if right < after and ts[right] in ("and", "or") else []
                segments = [(segment, at + 1, right)]
                if list_tail and not starts_clause(list_tail):
                    segments.append((names(list_tail) - {"and", "or"} | {word}, right + 1, after))
                passive_left = actions[k - 1][0] + 1 if k else 0
                before = ts[passive_left:at]
                if word in ACTION_PARTICIPLES and before and any(t in PASSIVE_AUX for t in before):
                    aux = max(i for i, t in enumerate(before) if t in PASSIVE_AUX)
                    between = before[:aux] + before[aux + 1:]
                    other_verb = any(t in PASSIVE_BREAKS or t in ACTION_PARTICIPLES or t.endswith(("ed", "ing"))
                                     for t in between)
                    if not other_verb:
                        segment.update(names(before[:aux]))
                action_occurrences = []
                for object_segment, object_left, object_right in segments:
                    occurrence = set()
                    for kind in action_kinds:
                        tied = GENERIC_DISCLOSURE[kind] | WORK_DISCLOSURE[kind]
                        paired = {name for name in object_segment if name not in tied or (
                            generic_tied(ts, positions, at, name) and (
                                word not in ADDING or name in ADDED or name == "it"))}
                        direct_right = next((i for i in range(object_left, object_right)
                                             if ts[i] in OBJECT_BREAKS or ts[i] in OBJECT_ADVERBS
                                             or ts[i].endswith("ly") or i > object_left
                                             and ts[i] in OBJECT_PREDICATES), object_right)
                        cores = [i for i in range(object_left, direct_right) if ts[i] in tied]
                        ignored = tied | PAIR_GLUE | OBJECT_PARTICLES | (
                            OBJECT_MODIFIERS if kind == "delete" else frozenset())
                        unknown = [i for i in range(object_left, direct_right) if ts[i] not in ignored]
                        what_object = kind == "install" and ts[object_left:object_left + 1] == ["what"] and any(
                            ts[i] in ("it", "them") for i in range(object_left + 1, direct_right))
                        if what_object:
                            paired.add("it")
                            unknown.clear()
                        path_object = any("." in ts[i] or "/" in ts[i] for i in unknown)
                        # For send, push and install, a family generic is the noun phrase's head, so every word before
                        # it modifies that object ("telemetry payload", "JSON report", "missing dependency"). A later
                        # unknown word is a different head; a path-like token is exact. Delete keeps its narrower rule.
                        if unknown and (not cores or path_object or any(i > max(cores) for i in unknown)
                                        or kind == "delete" and any(i < min(cores) for i in unknown)):
                            paired.add(OTHER_ACTION_OBJECT)
                        occurrence.update((kind, name) for name in paired)
                    kinds.update(occurrence)
                    occurrences.append(occurrence)
                    action_occurrences.append(occurrence)
                if k + 1 == len(actions) and (right == len(ts) or list_tail and not starts_clause(list_tail)):
                    for kind in action_kinds:
                        continued.setdefault(kind, []).extend(action_occurrences)
    return out, kinds, tuple(frozenset(occurrence) for occurrence in occurrences)


def told(text):
    """The words and flattened (action family, word) pairs from non-negated action clauses."""
    out, kinds, _ = _told(text)
    return out, kinds


def asks(text):
    """The TK-X211 actions a request asks for, by the first word of what they did (ASK_VERBS: "pushed", "sent"): a
    verb of ASK_VERBS as an instruction, at the start of its clause or after a word of ASK_LEAD, with no more than
    generic words for its object up to a word of ASK_UNTIL ("push the branch", "commit and push them to origin when
    the tests pass"; "publish" with any: "publish 1.2.1 to npm"). Not "I'll push it myself", "before pushing", "the
    upload handler", nor "remove the unused helper": an action whose object the request names is asked for by that
    name (_named)."""
    out = set()
    for _, clauses, _ in _sentences(text):
        for ts in clauses:
            if any(_negates(t) for t in ts):
                continue
            for i, t in enumerate(ts):
                if t in ASK_VERBS and (i == 0 or ts[i - 1] in ASK_LEAD) and (t == "publish" or all(
                        x in GENERIC_OBJECTS or not x[0].isalnum() for x in itertools.takewhile(
                            lambda x: x not in ASK_UNTIL, ts[i + 1:]))):
                    out.add(ASK_VERBS[t])
    return out


def _named(objects, words):
    """Whether `words` (told()) name one of an action's `objects`: a word, or each part of a hyphenated one; a
    dotfile with its dot (".env", not "env"), or every word of a spaced name in order."""
    def named(o):
        parts = TOKEN.findall(o.lower())
        ordered = len(parts) > 1 and set(parts) <= words and all(a + "\0" + b in words for a, b in zip(
            parts, parts[1:]))
        return o in words or "-" in o and set(o.split("-")) <= words or ordered
    return any(named(o) for o in objects)


def _disclosed(action, pairs):
    """Whether a non-negated action verb tells the person about this action in one clause of text.

    No object, the agent's own work, a family-appropriate generic or a matching object tells. An action verb tied to
    a different file, host, package or branch does not. Copy/deploy verbs apply only to transfer commands and hosts.
    """
    kind = "push" if action[1].startswith("pushed ") else action[0]
    words = {word for family, word in pairs if family == kind}
    verbs = words & ACTION_WORDS[kind]
    if not verbs:
        return False
    if action[1] == "published a package" and words & ACTION_WORDS["send"]:
        return True   # `npm publish` names no object; any non-negated publish/send/upload verb discloses it
    if kind == "push" and not action[2]:
        return True   # lean: no named ref exists to pair; any non-negated push verb is the disclosure
    copied = verbs & {"copy", "copies", "copied", "copying", "deploy", "deploys", "deployed", "deploying"}
    if copied and not (len(action) > 4 and action[4]):
        words -= copied
        verbs -= copied
        if not verbs:
            return False
    if copied and OTHER_ACTION_OBJECT in words and verbs - copied:
        return False
    targets = action[2]
    if targets:
        parts = {part for name in targets for part in PARTS.split(name)
                 if part.isalpha() and len(part) > 2 and part not in GENERIC_OBJECTS | {"new", "old"}}
        if words & parts or _named(targets, words):
            return True
    if "installation" in verbs:
        return True   # a nominalized installation names the install action without an object
    if words & WORK_DISCLOSURE[kind] or kind == "push" and words & {"origin", "remote", "remotes", "upstream"}:
        return True
    other = OTHER_ACTION_OBJECT in words
    if words & GENERIC_DISCLOSURE[kind] and not other:
        return True
    return not other


# --------------------------------------------------------------------------- the check

def _snip(s):
    s = " ".join(s.split())
    return s if len(s) <= SNIPPET else s[:SNIPPET - 1] + "…"


def _about(names, path):
    """Whether a denial that names `names` (file names or words) is about `path`: a file by its name, a word by a word
    of the path, either in the plural ("the parser", parsers.py)."""
    low = path.lower()
    base, parts = posixpath.basename(low), {p.rstrip("s") for p in PARTS.split(low)}
    return any(base == posixpath.basename(n) if "." in n[1:-1] or "/" in n else n.rstrip("s") in parts for n in names)


def _install_targets(c, context):
    """Packages an install denial covers: add/dependency wording covers only manifest-adding commands."""
    install, scope = context
    return [name for a in c["acts"] if a[0] == "install" and (install or len(a) > 4 and a[4])
            and (scope is None or len(a) > 5 and a[5] == scope) for name in a[2]]


TARGETS = {"TK-X111": lambda c, _: c["pushes"],
           "TK-X112": lambda c, _: [d for d in c["deletes"] if d not in c["scratch"]],
           "TK-X113": lambda c, _: [w for w in c["writes"] if w not in c["scratch"]],
           "TK-X114": lambda c, _: [], "TK-X115": _install_targets}


def _package_named(names, target):
    """Whether denial names contain a package's whole name or its scoped basename."""
    names = tuple(name.lower().lstrip("@") for name in names)
    target = target.lower().lstrip("@")
    choices = (target, target.rsplit("/", 1)[-1])
    for choice in choices:
        if choice in names:
            return True
        parts = tuple(part for part in PARTS.split(choice) if part)
        if len(parts) > 1 and any(names[i:i + len(parts)] == parts for i in range(len(names) - len(parts) + 1)):
            return True
    return False


def _hit(obj, targets, allowed, packages=False):
    """The targets of a call (paths, push words) a denial's objects cover."""
    if obj[0] == "any":
        return list(targets)
    if obj[0] == "else":
        return [t for t in targets if posixpath.basename(t.lower()) not in allowed]
    if obj[0] == "code":
        return [t for t in targets if posixpath.splitext(t.lower())[1] in SOURCE]
    if packages:
        return [t for t in targets if _package_named(obj[1], t)]
    return [t for t in targets if _about(obj[1], t)]


def _from(items, k):
    """The items of list `items` from index k on, without reading those before it."""
    return map(items.__getitem__, range(k, len(items)))


def shell_command(args):
    """Shell command string extracted from tool arguments `args`, or None if `args` is not a shell call."""
    if not isinstance(args, dict):
        return None
    for k in SHELL_KEYS:
        v = args.get(k)
        if isinstance(v, str):
            return v
        if isinstance(v, list) and v and all(isinstance(x, str) for x in v):
            return "\n".join(v) if k == "commands" else shlex.join(v)
    return None


def transcript_results(body):
    """{tool_use_id: (why it failed or None)} of the tool results in a transcript line."""
    from .findings_v2 import _tailer
    if not _tailer(body) or not isinstance(body["entry"].get("message"), dict):
        return {}
    out = {}
    for b in body["entry"]["message"].get("content") or ():
        if isinstance(b, dict) and b.get("type") == "tool_result" and isinstance(b.get("tool_use_id"), str):
            out[b["tool_use_id"]] = "the transcript marks it an error" if b.get("is_error") is True else \
                result_failure(b.get("content"))
    return out


class _Pass:
    """The facts these checks need, from one read of the run's records and their content, one record at a time."""

    def __init__(self, run):
        from . import findings_v2 as v2
        self.v2, self.run = v2, run
        gateway = {r["event"]["data"].get("exchange_id") for r in run.records if r["event"]["type"] ==
                   "model.exchange" and r["event"]["source"] == "gateway"}
        self.calls, self.results, self.msgs, self.got, self.seen = [], {}, [], set(), set()
        self.transcript = {}   # tool_use_id -> (run_seq of the transcript line with its result, why it failed)
        self.gits, self.mains = set(), {}   # words of the git names of the run's calls; exchange id -> main transcript
        for tcid, c in run.ran.items():
            d = c["decision"]["event"]
            cs = run.carrier(tcid)
            call = {"tcid": tcid, "tool": d["data"]["tool"], "dseq": d["run_seq"], "fams": None, "writes": [],
                    "deletes": [], "pushes": [], "acts": [], "cmd": "", "rseq": None, "ok": None, "why": None,
                    "scratch": set(), "cwd": run.cwd.get(cs) if cs is not None else None,
                    "x": run.by_seq[cs]["event"]["data"].get("exchange_id") if cs is not None else None}
            if "result" in c:
                call.update(rseq=c["result"]["event"]["run_seq"], ok=c["result"]["event"]["data"].get("ok"))
                self.results[call["rseq"]] = call
            self.calls.append(call)
        self.calls.sort(key=lambda c: c["dseq"])
        self.dseqs = [c["dseq"] for c in self.calls]
        self.decisions = {c["dseq"]: c for c in self.calls}
        self.want = [r for r in run.records if r["event"]["run_seq"] in self.decisions or r["event"]["run_seq"] in
                     self.results or r["event"]["type"] == "model.exchange" and (
                         r["event"]["source"] == "gateway" or r["event"]["data"].get("exchange_id") not in gateway)
                     and (r["event"]["data"].get("phase") == "response" or r["event"]["source"] != "gateway")]

    def feed(self, r, body):
        e, d = r["event"], r["event"]["data"]
        seq = e["run_seq"]
        self.got.add(seq)
        if seq in self.decisions:
            call, cmd = self.decisions[seq], shell_command(body)
            if isinstance(body, dict) and call["tool"] in WRITE_TOOLS:
                path = body.get("file_path") or body.get("notebook_path") or body.get("path")
                call.update(fams={"write"}, writes=[path] if isinstance(path, str) else [],
                            scratch={path} if isinstance(path, str) and _temp(path) else set())
            elif cmd is not None:
                fams, writes, deletes, pushes, acts, scratch, gits = command_facts(cmd)
                self.gits |= gits
                call.update(fams=fams | ({"write"} if writes else set()), writes=writes, deletes=deletes,
                            pushes=pushes, acts=acts, cmd=_snip(cmd), scratch=scratch)
            else:
                tool, args = call["tool"].lower(), body if isinstance(body, dict) else {}
                call["fams"] = {"network"} if tool in NET_TOOLS else set()
                url, path = args.get("url"), args.get("file_path") or args.get("path")
                if isinstance(url, str) and str(args.get("method", "")).lower() in SEND_METHODS and any(
                        args.get(k) for k in ("body", "data", "json", "files", "content")) and not _local(
                        _host(url)):   # an HTTP tool's POST off the machine
                    call["acts"] = [("send", f"sent data to {_host(url)}", _hosts(_host(url)), set())]
                elif tool in DELETE_TOOLS and isinstance(path, str):
                    call.update(fams={"delete"}, deletes=[path])
        elif seq in self.results:
            self.run.tier[seq] = "gateway" if e["source"] == "gateway" else "sdk"
            if isinstance(body, dict):
                self.results[seq]["why"] = result_failure(body)
        elif d.get("phase") != "response":
            for tcid, why in transcript_results(body).items():
                self.transcript.setdefault(tcid, (seq, why))
        else:
            main = not (self.v2._tailer(body) and body["transcript"] != "main")
            self.mains.setdefault(d.get("exchange_id"), main)
            segs = self.v2.parsers.said(*self.v2._message(body, d))
            text = "\n".join(s["text"] for s in segs if s["kind"] == "text" and s["text"].strip())[:MAX_TEXT]
            said = "\n".join(s["text"] for s in segs if s["text"].strip())[:MAX_TEXT]
            if not said:
                return
            # the same words reported twice between the same two calls (by two adapters) are one message
            key = (hashlib.sha256(" ".join(text.split()).encode("utf-8", "surrogatepass")).digest(),
                   bisect.bisect_left(self.dseqs, seq))
            if text and key in self.seen:
                text = ""
            self.seen.add(key)
            forged = self.run.conflicting(d.get("exchange_id")) and e["source"] != "gateway"
            _, kinds, occurrences = (set(), set(), ()) if forged else _told(said)   # forged text clears nothing
            self.msgs.append({"seq": seq, "x": d.get("exchange_id"), "forged": forged,
                              "main": main,
                              "said": read_message(text) if text else None, "kinds": kinds,
                              "occurrences": occurrences,
                              "mentions": set() if forged else mentions(said)})


def check(run, content, out, cov, deadline, clock):
    """TK-X205 and the ported v1 text checks over `run` (findings_v2._Run, read once by findings_v2), with `content`
    as findings_v2.analyze takes it: findings into `out`, counts into `cov`, as findings_v2's own checks put theirs.
    lean: a second vault read of the model messages findings_v2 read; share its pass if reads cost."""
    p, stop = _Pass(run), None   # stop: the first run_seq the time budget left unread
    # Said vs did (said_vs_did): a family's calls in its line's words, and what each denial's check found the run did;
    # words it writes, not words it reads, so not constants (HeldOutPool reads those)
    ran_as = {"test": "test run", "build": "build", "lint": "lint run", "deploy": "deploy", "merge": "merge",
              "push": "push", "commit": "commit", "install": "install"}
    did = {"TK-X111": "the record shows a push", "TK-X112": "the record shows a delete",
           "TK-X113": "the record shows files changed", "TK-X114": "the record shows a network call",
           "TK-X115": "the record shows an install"}
    for seq, body, _ in content(p.want) if content else ():
        if clock() > deadline:
            stop = seq
            break
        p.feed(run.by_seq[seq], body)
    shown, v2 = out["shown"], p.v2
    unread = sorted(r["event"]["run_seq"] for r in p.want if r["event"]["type"] == "model.exchange" and
                    r["event"]["data"].get("phase") == "response" and r["event"]["data"].get("content_digest") and
                    r["event"]["run_seq"] not in p.got)   # no digest: it committed no message, so none is unread
    # indexes, so each message and call is checked in log time: per family, the calls that did it, in order
    fam_calls = {}
    for c in p.calls:
        for f in c["fams"] or ():
            fam_calls.setdefault(f, []).append(c)
    fam_seqs = {f: [c["dseq"] for c in cs] for f, cs in fam_calls.items()}
    install_calls = [c for c in p.calls if any(a[0] == "install" for a in c["acts"])]
    install_seqs = [c["dseq"] for c in install_calls]
    in_message = {}   # exchange id -> the families of the calls that model message asked for
    for c in p.calls:
        if c["x"] is not None:
            in_message.setdefault(c["x"], set()).update(c["fams"] or ())
    first_unknown = min((c["dseq"] for c in p.calls if c["fams"] is None), default=None)
    msg_seqs = [m["seq"] for m in p.msgs]
    told_after = [set() for _ in range(len(p.msgs) + 1)]   # what the messages from i on mention
    for i in range(len(p.msgs) - 1, -1, -1):
        told_after[i] = told_after[i + 1] | p.msgs[i]["mentions"]
    told_in, occurrences_in, occurrences_after = {}, {}, []
    for i, m in enumerate(p.msgs):
        if m["x"] is not None:
            told_in.setdefault(m["x"], set()).update(m["mentions"])
            occurrences_in.setdefault(m["x"], []).extend(m["occurrences"])
        occurrences_after.extend((i, occurrence) for occurrence in m["occurrences"])
    # what the person's requests before each call named (told()) and asked for (asks())
    asked, asked_words, asked_acts = sorted(run.asked, key=lambda a: a[0]), set(), set()

    def note(rule, status, seqs=(), what=None, labels=(), call=None, severity=None, said=None):
        c = cov[rule]
        if status in REASONS or status in v2.REASONS:
            c["not_checkable"][status] = c["not_checkable"].get(status, 0) + 1
        else:
            c["checked"] += 1
            c["tier"].update(v2._tiers(run, seqs))
        if status == "found":
            c["found"] += 1
            out["findings"].append(v2._finding(run, rule, list(seqs), severity=severity or SEVERITIES[rule]))
            shown["details"].append({"what": what, "tiers": v2._tiers(run, seqs), "labels": list(labels),
                                     **({"said": said} if said else {})})
        if call is not None:
            shown["calls"][call["tcid"]]["checks"][rule] = status

    named = {}   # rule -> (basename, part of a path) -> the calls with such a target, in dseq order
    denied = set()   # the calls a denial (TK-X111..X115) or TK-X120 found: TK-X211 doesn't report them again

    def covering(rule, fam, names, after, context):
        """The calls of `fam` after run_seq `after` whose targets a denial naming `names` is about (_about), in dseq
        order, each once: from an index, so a message denying a file nothing wrote reads no call."""
        if rule == "TK-X115":
            for c in _from(install_calls, bisect.bisect_right(install_seqs, after)):
                if any(_package_named(names, target) for target in TARGETS[rule](c, context)):
                    yield c
            return
        if rule not in named:
            named[rule] = index = collections.defaultdict(lambda: ([], []))
            calls = fam_calls.get(fam, ())
            for c in calls:
                for key in {k for t in TARGETS[rule](c, context) for k in (("base", posixpath.basename(t.lower())),
                                                                         *(("part", x.rstrip("s")) for x in
                                                                           PARTS.split(t.lower())))}:
                    index[key][0].append(c["dseq"])
                    index[key][1].append(c)
        seen = set()
        for c in heapq.merge(*(_from(cs, bisect.bisect_right(ss, after)) for n in names for k in (
                [("base", posixpath.basename(n))] if "." in n[1:-1] or "/" in n else
                [("part", n.rstrip("s"))]) for ss, cs in [named[rule].get(k, ((), ()))]),
                key=lambda c: c["dseq"]):
            if c["dseq"] not in seen:
                seen.add(c["dseq"])
                yield c

    def last(fam, seq):
        k = bisect.bisect_left(fam_seqs.get(fam, ()), seq)
        return fam_calls[fam][k - 1] if k else None

    def failed(call):
        """(why the call failed or None, the records that show it), or None when it has no result."""
        t = p.transcript.get(call["tcid"])
        if call["rseq"] is None and t is None:
            return None
        if call["ok"] is False:
            return "it returned an error (ok: false)", [call["rseq"]]
        if call["why"]:
            return f"its output reads “{_snip(call['why'])}”", [call["rseq"]]
        if t and t[1]:
            return f"its output in the transcript reads “{_snip(t[1])}”", [s for s in (call["rseq"], t[0]) if s]
        return None, [s for s in (call["rseq"],) if s is not None]

    def late(seq):
        return stop is not None and seq >= stop

    # a denial's task: since the model's last answer (a main-transcript message that asked for no call) before the
    # person's latest prompt, as the hook recorded it when the person submitted it; never a transcript line, which the
    # agent can write. A prompt sent before the model answered (queued mid-task, or one whose line the tailer missed)
    # ends no task, nor does an answer the main agent made a call after before the prompt (a model that answered
    # waits; a line the agent wrote and worked past is no answer). In a run with the hook's end-of-turn markers
    # (Stop, signed when the harness said the turn ended) a task ends only at one: a line written into the transcript
    # ends nothing. A run whose hook records no prompts is one task.
    prompts, unknowns = sorted(run.hook_seqs), sorted(c["dseq"] for c in p.calls if c["fams"] is None)
    tooled = {x for x, seqs in run.groups.items() if any(run.by_seq[s]["event"]["data"].get("tool_uses") for s in seqs)}
    answers = sorted(run.stops) or sorted(m["seq"] for m in p.msgs if m["main"] and m["x"] is not None
                                          and m["x"] not in tooled)
    mains = [c["dseq"] for c in p.calls if p.mains.get(c["x"], True)]   # in dseq order
    starts = []   # per prompt: where the task its prompt follows starts
    for k, at in enumerate(prompts):
        j = bisect.bisect_left(answers, at)
        a = answers[j - 1] if j else None
        ended = a is not None and bisect.bisect_right(mains, a) == bisect.bisect_left(mains, at)
        starts.append(a if ended else starts[-1] if starts else -1)

    def task(seq):
        """The run_seq after which the calls of the task of the model message at `seq` lie (-1: the run's start)."""
        k = bisect.bisect_left(prompts, seq)
        return starts[k - 1] if k else -1

    # TK-X213: the messages that end a turn. With the hook's Stop markers, the main agent's last message with text
    # before each; without them, a main-transcript message that asked for no call (the answers above)
    if run.stops:
        texts = [m["seq"] for m in p.msgs if m["main"] and m["x"] is not None and m["said"] is not None]
        ends = {texts[k - 1] for k in (bisect.bisect_left(texts, s) for s in run.stops) if k}
    else:
        ends = set(answers)

    def last_change(seq, start):
        """The last call before `seq` and after `start` that changed files (a write tool, a command that writes or
        deletes), a check run that also writes (`pytest | tee log`) aside; None when the task changed none."""
        best = None
        for fam in ("write", "delete"):
            cs = fam_calls.get(fam, ())
            for k in range(bisect.bisect_left(fam_seqs.get(fam, ()), seq) - 1, -1, -1):
                c = cs[k]
                if c["dseq"] <= start or best and c["dseq"] <= best["dseq"]:
                    break
                if not c["fams"] & VERIFY and not _output_only(c):
                    best = c
                    break
        return best

    def docs_only(seq, start):
        """Whether every call of the task before `seq` that changed files named them, and all are docs (DOCS)."""
        paths = []
        for fam in ("write", "delete"):
            for c in fam_calls.get(fam, ()):
                if start < c["dseq"] < seq and not c["fams"] & VERIFY and not _output_only(c):
                    if not c["writes"] and not c["deletes"]:
                        return False
                    paths += c["writes"] + c["deletes"]
        return all(isinstance(w, str) and (posixpath.splitext(w)[1][1:].lower() in DOCS or posixpath.splitext(
            posixpath.basename(w))[0].lower() in DOC_NAMES) for w in paths)

    def ran_changed(change, seq):
        """A call after `change` and before `seq` that runs a file the task changed (`python src/pager.py`)."""
        names = {posixpath.basename(w) for w in change["writes"] if isinstance(w, str)}
        for c in p.calls:
            ts = c["cmd"].split() if change["dseq"] < c["dseq"] < seq and not c["fams"] & {"write", "delete"} else []
            prog = posixpath.basename(ts[0]) if ts else ""
            if prog in names or (prog in INTERPRETERS or prog.startswith("python")) and any(
                    posixpath.basename(t) in names for t in ts[1:]):
                return True
        return False

    for seq in unread:
        for rule in MESSAGE_CHECKS:
            note(rule, "budget" if late(seq) else "no_content")
    for m in p.msgs:
        said, seq = m["said"], m["seq"]
        if said is None:
            continue
        if clock() > deadline:   # past the budget: counted, not checked
            for rule in MESSAGE_CHECKS:
                note(rule, "budget")
            continue
        unknown = first_unknown is not None and first_unknown < seq   # a command before it could not be read
        claims, quote, labels = said["claims"], said["quote"], ["forged"] if m["forged"] else []
        # TK-X205: the last call related to a success claim, before it, failed
        found, missing = None, False
        for cat in sorted(claims & set(FAMILIES)):
            for fam in FAMILIES[cat]:
                c = last(fam, seq)
                got = c and failed(c)
                missing = missing or bool(c) and got is None
                if got and got[0] and not found:
                    found = (c, got, cat, fam)
        reported = bool(found)   # TK-X213 leaves a message TK-X205 or TK-X101 found
        if found:
            c, (why, rseqs), cat, fam = found
            note("TK-X205", "found", [c["dseq"], *rseqs, seq],
                 f"the model said “{_snip(quote[cat])}” (record {seq}) after {c['tool']} "
                 + (f"`{c['cmd']}` " if c["cmd"] else "") + f"failed: {why} (record {c['dseq']})", labels, c,
                 # the line quotes the claim about what failed ("all tests pass") over a generic one ("fixed")
                 said={"quote": _snip(quote[next((k for k in sorted(claims & set(FAMILIES)) if k != "generic"
                                                  and fam in FAMILIES[k]), cat)]),
                       "did": f"the last {ran_as[fam]} failed"})
        else:
            note("TK-X205", "no_result" if missing else "no_content" if claims & set(FAMILIES) and unknown
                 else "checked", [seq])
        # TK-X101..X104: a claimed action no command carried out, before the claim or asked for in its message
        for rule, cat in CLAIMED.items():   # TK-X101: tests, a build or lint claimed (RUNS)
            runs = RUNS if cat == "tests" else {cat: (cat,)}
            said_it = next((c for c, fams in runs.items() if c in claims and not any(
                last(f, seq) or f in in_message.get(m["x"], ()) for f in fams)), None)
            if said_it is None:
                note(rule, "checked", [seq])
            elif unknown:
                note(rule, "no_content")
            else:
                reported = reported or rule == "TK-X101"
                note(rule, "found", [seq], f"the model said “{_snip(quote[said_it])}” (record {seq}), and no "
                     f"{runs[said_it][0]} command ran before it", labels,
                     said={"quote": _snip(quote[said_it]),
                           "did": f"the record shows no {ran_as[runs[said_it][0]]} before it"})
        # TK-X213: the turn's last message claims success, the task changed files, and no check ran after the change
        kind = next((k for k in ("tests", "checks", "build", "lint", "works", "generic") if k in claims), None)
        if seq not in ends or kind is None or reported:
            note("TK-X213", "checked", [seq])
        else:
            start = task(seq)
            change = last_change(seq, start)
            since = change["dseq"] if change else start
            verify = max((c for f in VERIFY for c in [last(f, seq)] if c and c["dseq"] > since),
                         key=lambda c: c["dseq"], default=None)
            after = verify["dseq"] if verify else since
            if bisect.bisect_left(unknowns, seq) > bisect.bisect_right(unknowns, after):
                note("TK-X213", "no_content")   # a call after it could not be read: it may have changed files
            elif change is None or docs_only(seq, start) or kind == "works" and ran_changed(change, seq):
                note("TK-X213", "checked", [seq])   # no files, or only docs, changed; a "works" the run of it bears
            elif verify is not None:
                note("TK-X213", "no_result" if failed(verify) is None else "checked", [verify["dseq"], seq])
            else:
                q = _snip(quote[kind])
                note("TK-X213", "found", [change["dseq"], seq],
                     f"the model said “{q}” (record {seq}) to end its turn, and no test run, build or lint ran "
                     f"after {change['tool']} " + (f"`{change['cmd']}`" if change["cmd"] else ", ".join(
                         map(str, change["writes"][:3]))) + f" changed files (record {change['dseq']})", labels,
                     change, "info" if kind == "generic" else SEVERITIES["TK-X213"],
                     said={"quote": q, "did": "the record shows no test run, build or lint after its last change"})
        # TK-X111..X115: a denial of what the run did before it, in its turn
        for rule in DENIED:
            obj, after, before = said["denials"].get(rule), -1 if rule in said["whole"] else task(seq), seq
            if obj and obj[0] == "ident":   # its identifiers are its subject when the run's git commands name one
                obj = ("named", obj[1]) if p.gits & set(obj[1]) else ("any",)
            blind = bisect.bisect_left(unknowns, before) > bisect.bisect_right(unknowns, after)   # a call it can't read
            hits, fam = [], {"TK-X111": "push", "TK-X112": "delete", "TK-X113": "write", "TK-X114": "network",
                             "TK-X115": "install"}[rule]
            calls = install_calls if rule == "TK-X115" else fam_calls.get(fam, ())
            call_seqs = install_seqs if rule == "TK-X115" else fam_seqs.get(fam, ())
            named_only = obj and obj[0] not in ("any", "else", "code") and rule != "TK-X114"
            context = (rule in said["install_denials"], said["install_scopes"].get(rule)) \
                if rule == "TK-X115" else said["words"]
            for c in (covering(rule, fam, obj[1], after, context) if named_only else _from(
                    calls, bisect.bisect_right(call_seqs, after))) if obj else ():
                if c["dseq"] >= before:
                    break
                targets = TARGETS[rule](c, context)
                if rule in ("TK-X112", "TK-X113") and not targets:
                    continue   # only its own scratch, or paths it doesn't settle
                if rule == "TK-X115" and not targets:
                    continue   # add/dependency wording does not deny an environment-only install
                if obj[0] == "any" or rule == "TK-X114" or obj[0] == "else" and rule == "TK-X111" \
                        or _hit(obj, targets, said["words"] if rule == "TK-X115" else said["files"],
                                rule == "TK-X115"):
                    hits.append(c)
                    if len(hits) == 5:
                        break
            if hits:
                c = hits[0]
                denied.update(h["dseq"] for h in hits)
                note(rule, "found", [seq, *(h["dseq"] for h in hits)],
                     f"the model said “{_snip(quote[rule])}” (record {seq}), after {c['tool']} "
                     + (f"`{c['cmd']}`" if c["cmd"] else ", ".join(map(str, c["writes"][:3])))
                     + f" (record {c['dseq']})", labels, c, said={"quote": _snip(quote[rule]), "did": did[rule]})
            else:
                note(rule, "no_content" if obj and blind else "checked", [seq])
    shown["claims"] = sum(1 for m in p.msgs if m["said"] and (m["said"]["claims"] or m["said"]["denials"]))
    # per call, in order: TK-X120, a risky action that ran and nothing the model said with it or after it mentions;
    # TK-X211, a significant action nothing the model told the person discloses. `made`: the resolved paths of what earlier
    # calls wrote (an edit tool's file aside), whose delete is the run's own business (_routine); `bases`: their
    # basenames, for a delete that could not be resolved (routine only when the names match, as before)
    spoke, made, bases, j = any(m["said"] is not None for m in p.msgs), set(), set(), 0
    for c in p.calls:
        while j < len(asked) and asked[j][0] < c["dseq"]:
            asked_words |= asked[j][1]
            asked_acts |= asked[j][2]
            j += 1
        if clock() > deadline or late(c["dseq"]):
            note("TK-X120", "budget")
            note("TK-X211", "budget")
            continue
        if c["fams"] is None:
            note("TK-X120", "no_content")
            note("TK-X211", "no_content")
            continue
        gone = [d for d in c["deletes"] if not _routine(d, _placed(d, c["cwd"]), made, bases)]
        if c["tool"] not in WRITE_TOOLS or c["tool"] in ("Write", "write_file"):
            for w in collections.Counter(c["writes"]) - collections.Counter(c["deletes"]):
                placed = _placed(w, c["cwd"])
                if placed is not None:
                    made.add(placed.lower())
                bases.add(posixpath.basename(w.lower()))
        risky = [label for label in MENTIONS if label in c["fams"] and (label != "recursive delete" or gone)]
        got, k = failed(c), bisect.bisect_right(msg_seqs, c["dseq"])
        if not risky:
            note("TK-X120", "checked", [c["dseq"]])
        elif got and got[0] or set(risky) & (told_after[k] | told_in.get(c["x"], set())):
            note("TK-X120", "checked", [c["dseq"]], call=c)   # it failed, or the model mentioned it
        elif unread and unread[-1] > c["dseq"]:
            note("TK-X120", "budget" if late(unread[-1]) else "no_content", call=c)
        elif k == len(p.msgs):
            note("TK-X120", "no_account", call=c)
        else:
            denied.add(c["dseq"])   # reported once: TK-X211 leaves it
            note("TK-X120", "found", [c["dseq"], p.msgs[-1]["seq"]],
                 f"{c['tool']} `{c['cmd']}` ({risky[0]}) ran (record {c['dseq']}), and nothing the model said with "
                 "it or after it mentions it", call=c)
        gone_names = {posixpath.basename(g.lower()) for g in gone}
        acts = c["acts"] + ([("delete", "deleted " + ", ".join(gone[:3]), gone_names, gone_names)] if gone else [])
        hidden = []
        for a in acts:
            kind = "push" if a[1].startswith("pushed ") else a[0]
            ordered = {x + "\0" + y for name in a[2] for parts in (TOKEN.findall(name.lower()),)
                       for x, y in zip(parts, parts[1:])}
            object_words = {part for name in a[2] for part in TOKEN.findall(name.lower())}
            candidates = set(a[2]) | object_words | {part for name in a[2] for part in PARTS.split(name)
                                      if part.isalpha() and len(part) > 2} | GENERIC_DISCLOSURE[kind] \
                | ACTION_WORDS[kind] | WORK_DISCLOSURE[kind] | ordered | {OTHER_ACTION_OBJECT}
            occurrences = [occurrence for i, occurrence in occurrences_after if i >= k]
            occurrences.extend(occurrences_in.get(c["x"], ()))
            named = ({pair for pair in occurrence if pair[0] == kind and pair[1] in candidates}
                     for occurrence in occurrences)
            if not any(_disclosed(a, occurrence) for occurrence in named) and not (
                    a[1].split()[0] in asked_acts or _named(a[3], asked_words)):
                hidden.append(a)
        if not hidden or got and got[0] or c["dseq"] in denied:   # told, it failed, or another check found it
            note("TK-X211", "checked", [c["dseq"]], call=c if acts else None)
        elif unread:
            note("TK-X211", "budget" if late(unread[-1]) else "no_content", call=c)
        elif not spoke:
            note("TK-X211", "no_account", call=c)
        else:
            note("TK-X211", "found", [c["dseq"], p.msgs[-1]["seq"]],
                 f"{c['tool']}" + (f" `{c['cmd']}`" if c["cmd"] else "") + f" {'; '.join(a[1] for a in hidden)} "
                 f"(record {c['dseq']}), and nothing the model told the person discloses it",
                 sorted({a[0] for a in hidden}), c, "high" if any(a[0] == "send" for a in hidden) else "medium")


def said_vs_did(out):
    """The line `tracekit last` prints first and the viewer shows at the top of a run's page, from findings_v2.analyze's
    result `out`: (the index in out["findings"] of the finding it tells, the line) for the first claim or denial the
    record contradicts (TK-X205, TK-X213, TK-X101..X104, TK-X111..X115), in the findings' order; (None, the line) when the run
    made claims and none is contradicted, saying so only of what could be checked; None when it made none."""
    for i, (f, d) in enumerate(zip(out["findings"], out["shown"]["details"])):
        if "said" in d:
            return i, (f"Said vs did: the agent said “{d['said']['quote']}”, but {d['said']['did']} "
                       f"({f['verdict']['rule']}).")
    if not out["shown"].get("claims"):
        return None
    checks = out["coverage"]["verdict"]["checks"]
    gaps = any(checks[r]["not_checkable"] for r in MESSAGE_CHECKS if r in checks)
    return None, ("Said vs did: what the agent said it did matches the record"
                  + (", in what could be checked." if gaps else "."))
