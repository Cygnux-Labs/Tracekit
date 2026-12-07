"""What changed on disk around a tool call, as a harness hook sees it: a snapshot of the session's folder before the
call (`snapshot`) and, after it, the files that differ (`changes`), each as a path digest and, for a file small enough
to read, a content digest. Sent to the signer as `observe_workspace` (ext workspace.effect); the hook's word, which the
agent's own process can influence, so it is a report and no proof.

In a git work tree the snapshot is `git status` (what is dirty, untracked or ignored, with size and mtime): the cost of
the repository's status, not of its size. A repository whose own config has git's built-in file system monitor on
(`core.fsmonitor` a boolean true) keeps it on, so git checks no file and the look costs the monitor's answer; a value
that names a program stays off. Anywhere else it is a capped walk of the folder. Neither reads a file's
contents before the call; after it, only the changed ones are read, up to a size cap each and in all. `.git/` is never
looked at. Paths and digests only leave this module: a file's content never does, `.env` files included.
"""
import hashlib
import os
import re
import stat
import subprocess
import time

MAX_CHANGES = 200   # the changes one report lists (the RPC contract's cap); `more` counts the rest
MAX_ENTRIES = 5000   # files a snapshot lists: a git status or a walk past it is cut and says so
FILE_CAP = 1 << 20   # bytes of a file whose content is hashed; a bigger one is a path and a size only
READ_CAP = 8 << 20   # bytes hashed for one call in all
BUDGET_S = 0.1   # seconds git or a walk may take for one look: past it the look is cut and the report says truncated
HASH_S = 0.02   # seconds the changed files' hashing may take after a call
GIT = ("git", "-c", "core.untrackedCache=false")
STATUS = ("status", "--porcelain=v2", "--branch", "-z", "--untracked-files=all", "--ignored=matching", "--no-renames")
HEAD = re.compile(r"(?:[0-9a-f]{40}|\(initial\))\Z")   # `# branch.oid`: the commit HEAD names, or before the first commit
TRUE = frozenset(("true", "yes", "on", "1"))   # git's spellings of a boolean true
_FORCED = {"GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}   # git's environment: ours, with these


def _stat(path):
    """[size, mtime_ns] of the file or link at `path`, [-1, mtime_ns] for a directory (a collapsed ignored one: its
    own mtime, which changes only with its direct entries), or None when it is gone."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return [-1 if stat.S_ISDIR(st.st_mode) else st.st_size, st.st_mtime_ns]


def _root(cwd):
    """The git work tree `cwd` is in (the nearest folder up with a `.git`), or None."""
    path = os.path.abspath(cwd)
    while not os.path.lexists(os.path.join(path, ".git")):
        path, up = os.path.split(path)[0], path
        if path == up:
            return None
    return path


def _git_dir(root):
    """The git dir of the work tree `root` (`.git` a folder, or a file naming the git dir of a linked worktree or a
    submodule), or None."""
    dot = os.path.join(root, ".git")
    if os.path.isdir(dot):
        return dot
    try:
        with open(dot, encoding="utf-8", errors="replace") as f:
            line = f.readline().strip()
    except OSError:
        return None
    if not line.startswith("gitdir:"):
        return None
    return os.path.join(root, line[len("gitdir:"):].strip())


def _config(path):
    """(core.fsmonitor, extensions.worktreeConfig) as the config file at `path` leaves them: the last value git would
    read there (`None` for unset, the text otherwise, `"true"` for a bare key) and the boolean, or None when the file
    can't be read. Includes are not followed and a file over a megabyte or a line that continues stops the read: what
    they'd say is missed, which costs the monitor's speed, never the look's accuracy."""
    try:
        if os.path.getsize(path) > 1 << 20:
            return None
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    fsmonitor, worktree, section = None, False, None
    for raw in lines:
        line = raw.strip()
        if not line or line[0] in "#;" or raw.rstrip().endswith("\\"):
            continue
        if line.startswith("["):
            head = line[1:].split("]", 1)[0]
            section = head.strip().lower() if '"' not in head else None   # [core "x"] is another section
            continue
        key, eq, value = line.partition("=")
        key, value = key.strip().lower(), value.strip()
        if section == "extensions" and key == "worktreeconfig":
            worktree = value.lower() in TRUE if eq else True
        elif section == "core" and key == "fsmonitor":
            if not eq:
                fsmonitor = "true"
            elif value.startswith('"'):
                end = value.find('"', 1)
                fsmonitor = value[1:end] if end > 0 else value[1:]
            else:
                fsmonitor = value.split("#", 1)[0].split(";", 1)[0].strip()
    return fsmonitor, worktree


def _common_dir(gitdir):
    """The dir the git dir `gitdir` keeps its config in: its own, or the one its `commondir` file names (a linked
    worktree's git dir has only the worktree's own files; the repository's config is the common dir's)."""
    try:
        with open(os.path.join(gitdir, "commondir"), encoding="utf-8", errors="replace") as f:
            named = f.readline().strip()
    except OSError:
        return gitdir
    return os.path.join(gitdir, named) if named else gitdir


def _fsmonitor_on(root):
    """Whether the work tree `root`'s own config has git's built-in file system monitor on: `core.fsmonitor` a boolean
    true, read from the work tree's config (and `config.worktree` when the repository keeps its config per worktree),
    as git reads them. Only a boolean: a value that names a path is a program the folder's config could point anywhere,
    and it stays off. The look repeats this decision on git's command line, so a `GIT_CONFIG_*` in the agent's
    environment can't turn a monitor on that way either."""
    gitdir = _git_dir(root)
    read = _config(os.path.join(_common_dir(gitdir), "config")) if gitdir else None
    if read is None:
        return False
    fsmonitor, worktree = read
    if worktree:
        per_worktree = _config(os.path.join(gitdir, "config.worktree"))
        if per_worktree and per_worktree[0] is not None:
            fsmonitor = per_worktree[0]
    return fsmonitor is not None and fsmonitor.lower() in TRUE


def _git(cwd, fsmonitor, *args):
    """Start git in `cwd`, running in a process of its own from now: its Popen, or None when it can't start.
    `fsmonitor`: whether the work tree has git's built-in file system monitor on; the decision goes on the command
    line, above the folder's config and any `GIT_CONFIG_*` in the environment."""
    try:
        return subprocess.Popen([*GIT, "-c", "core.fsmonitor=%s" % ("true" if fsmonitor else "false"), "-C", cwd,
                                 *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env={**os.environ, **_FORCED},
                                stdin=subprocess.DEVNULL)
    except OSError:
        return None


def _status(git, timeout):
    """({path: kind}, cut, head) of the git status process `git` started in a work tree: kind `?` untracked, `!` ignored
    (a directory, with its slash, when the whole of it is), `M` tracked and changed; `head`: the commit its `# branch.oid`
    header names (40 hex, or `(initial)` before the first commit), None if it names none; None when git can't say in
    `timeout` seconds from now."""
    try:
        out, _ = git.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        git.kill()
        git.communicate()
        return None
    if git.returncode != 0:
        return None
    found, head = {}, None
    for entry in out.split(b"\0"):
        kind = entry[:1].decode("ascii", "replace")
        if entry.startswith(b"# branch.oid "):
            oid = entry[13:].decode("ascii", "replace")
            head = oid if HEAD.match(oid) else None
            continue
        if kind in "?!" and entry:
            path = entry[2:]
        elif kind in ("1", "u"):   # "1 XY sub mH mI mW hH hI path", "u XY sub m1 m2 m3 mW h1 h2 h3 path"
            path, kind = entry.split(b" ", 8 if kind == "1" else 10)[-1], "M"
        else:
            continue
        if len(found) >= MAX_ENTRIES:
            return found, True, head
        found[os.fsdecode(path)] = kind
    return found, False, head


def _walk(root, deadline):
    """({path: kind}, cut): the files under `root`, `.git` left out, up to MAX_ENTRIES and `deadline`."""
    found, stack = {}, [""]
    while stack:
        rel = stack.pop()
        try:
            with os.scandir(os.path.join(root, rel)) as it:
                for e in it:
                    if len(found) >= MAX_ENTRIES or time.monotonic() > deadline:
                        return found, True
                    path = os.path.join(rel, e.name)
                    if e.is_dir(follow_symlinks=False):
                        if e.name != ".git":
                            stack.append(path)
                    else:
                        found[path] = "?"
        except OSError:
            continue
    return found, False


def begin(cwd):
    """Start a look at the folder `cwd`: in a work tree git begins its status at once, in a process of its own, so the
    caller's other work (the signer calls, its imports) goes on beside it. -> `finish(budget_s)`, the folder as it is
    now: {root, scan: git|walk, files: {path: [size, mtime_ns] or None if gone}, kinds: {path: kind}, cut}; None when
    `cwd` is no folder. `budget_s`: how long finish waits for git, counted from its call, so a look is cut only for
    time the caller spends waiting on it, never for time the caller spent elsewhere; past it the snapshot is what was
    read so far, cut."""
    if not isinstance(cwd, str) or not os.path.isdir(cwd):
        return lambda budget_s=BUDGET_S: None
    work_tree = _root(cwd)
    monitor = bool(work_tree) and _fsmonitor_on(work_tree)
    git = work_tree and _git(work_tree, monitor, *STATUS)

    def finish(budget_s=BUDGET_S):
        start = time.monotonic()
        listed, scan, root = git and _status(git, budget_s), "git", work_tree
        if listed is None and monitor:   # a monitor this git can't use here: one more look, with it off
            left = budget_s - (time.monotonic() - start)
            again = left > 0 and _git(work_tree, False, *STATUS)
            listed = again and _status(again, left)
        if not listed:   # no work tree, or git said nothing in time: a capped walk of the folder
            scan, root = "walk", cwd
            listed = _walk(cwd, start + budget_s)
        kinds, cut, head = (*listed, None)[:3] if scan == "walk" else listed
        return {"root": root, "scan": scan, "kinds": kinds, "cut": cut, "head": head,
                "files": {p: _stat(os.path.join(root, p.rstrip("/"))) for p in kinds}}
    return finish


def snapshot(cwd, budget_s=BUDGET_S):
    """The folder `cwd` as it is now (begin's look, finished at once)."""
    return begin(cwd)(budget_s)


def _digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _content(path, size, budget):
    """The digest of the file at `path` when it is a regular file within the caps, else None; `budget`: [bytes left]."""
    if not 0 <= size <= min(FILE_CAP, budget[0]):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return None
            data = f.read(FILE_CAP + 1)
    except OSError:
        return None
    if len(data) > FILE_CAP:
        return None
    budget[0] -= len(data)
    return _digest(data)


def changes(before, after, budget_s=HASH_S):
    """{scan, changes, more, truncated, elapsed_ms} of what differs between two snapshots of one folder, or None when
    nothing does and neither look was cut. A change is {op: created|modified|deleted, path, size, digest?}."""
    start = time.monotonic()
    cut = before["cut"] or after["cut"]
    if before["scan"] != after["scan"]:   # a look that fell from git to a walk can't be compared with one that didn't
        return {"scan": after["scan"], "changes": [], "more": 0, "truncated": True, "elapsed_ms": 0,
                **({"head": after["head"]} if after.get("head") else {})}
    root, found = after["root"], []
    for path in sorted({*before["files"], *after["files"]}):
        was = before["files"].get(path)   # None: gone (or, not listed, a clean file: not compared)
        now = after["files"][path] if path in after["files"] else _stat(os.path.join(root, path.rstrip("/")))
        if path in before["files"] and now == was:
            continue
        op = "deleted" if now is None else "created" if (path not in before["files"] and after["kinds"].get(
            path) in ("?", "!") or path in before["files"] and was is None) else "modified"
        found.append((op, path, now))
    if not found and not cut:
        return None
    budget, out = [READ_CAP], []
    for op, path, now in found[:MAX_CHANGES]:
        size = max(now[0], 0) if now else 0
        c = {"op": op, "path": path.encode("utf-8", "replace").decode("utf-8"), "size": size}
        if now and now[0] >= 0 and time.monotonic() - start < budget_s:
            digest = _content(os.path.join(root, path), size, budget)
            if digest:
                c["digest"] = digest
        out.append(c)
    report = {"scan": after["scan"], "changes": out, "more": max(len(found) - MAX_CHANGES, 0),
              "truncated": cut or time.monotonic() - start >= budget_s,
              "elapsed_ms": int((time.monotonic() - start) * 1000)}
    if after.get("head"):   # where the work happened: the repository's HEAD this look saw (git's `# branch.oid`)
        report["head"] = after["head"]
    return report
