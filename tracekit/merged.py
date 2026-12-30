"""`tracekit report --merged DIR`: how many lines that verified agent runs wrote reached a branch, split by whether a
person reviewed them (docs/viewer.md#merged-agent-lines).

It walks the branch's first-parent commits in the window. For each, every version of a touched file in the merge's
range (parent..commit) is hashed and opened against the `workspace.effect` digest commitments of the verified runs
(each opened with its record's salt from the content vault, proof._content_matches). A line the commit adds counts as
an agent's when its text is in a version an agent left exactly; a person's later edits never count.

Each change is then placed by the forge:
- reviewed: a pull request merged it and someone other than its author, not a bot or an app, has an APPROVED latest
  review whose commit_id is the PR's head at merge;
- not reviewed: a direct push, a PR with no approval, one approved only by its author or a bot, or one whose approvals
  are of an earlier commit;
- unknown: anything the forge could not answer in full (no `gh`, no credentials, an error on any page, more than one
  PR that could have merged it). Unknown is never counted as reviewed.
"""
import json
import re
import subprocess

from . import proof

BUCKETS = ("reviewed", "not_reviewed", "unknown")
FORGES = ("github", "none")
_REMOTE = re.compile(r"^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
                     r"(?P<slug>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$")


def _git(cwd, *args):
    """stdout bytes of `git args` in `cwd`, or None when git can't say."""
    try:
        p = proof._git_bytes(list(args), cwd=cwd, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout if p.returncode == 0 else None


def first_parent(cwd, branch, since, until):
    """[(commit, parent)] of `branch`'s first-parent history with a committer time in [since, until), oldest first; a
    root commit has no parent to compare and is left out. ValueError when git can't read the branch."""
    out = _git(cwd, "log", "--first-parent", "--reverse", "--format=%H %ct %P", branch, "--")
    if out is None:
        raise ValueError(f"git can't read branch {branch!r} in {cwd}")
    got = []
    for line in out.decode().splitlines():
        sha, ct, *parents = line.split()
        if parents and since <= int(ct) < until:
            got.append((sha, parents[0]))
    return got


def _lines(blob):
    return {ln.rstrip(b"\r") for ln in blob.split(b"\n")}


def _added(cwd, parent, commit, rel):
    """The lines `commit` adds to `rel` against `parent` (git diff -U0), or None for a binary file or one git can't
    diff."""
    out = _git(cwd, "diff", "-U0", "--no-renames", "--no-ext-diff", "--no-color", parent, commit, "--", rel)
    if out is None or b"\nBinary files " in out or out.startswith(b"Binary files "):
        return None
    return [ln[1:].rstrip(b"\r") for ln in out.split(b"\n") if ln.startswith(b"+") and not ln.startswith(b"+++ ")]


def agent_lines(cwd, parent, commit, changes):
    """({rel: lines}, matched run ids, files git couldn't read) of the lines `commit` adds that an agent wrote.
    `changes`: rel -> [(run_id, change)] of the verified runs' opened workspace changes."""
    files = _git(cwd, "diff", "--name-only", "-z", "--no-renames", parent, commit)
    if files is None:
        return {}, set(), ["(the commit's files)"]
    out, runs, unread = {}, set(), []
    for rel in filter(None, files.decode("utf-8", "replace").split("\0")):
        mine = [(rid, c) for rid, c in changes.get(rel, ()) if c["op"] != "deleted"]
        if not mine:
            continue
        shas = _git(cwd, "rev-list", f"{parent}..{commit}", "--", rel)
        if shas is None:
            unread.append(rel)
            continue
        written = set()
        for sha in dict.fromkeys(shas.decode().split()):
            blob = proof._blob({"cwd": cwd}, sha, rel)
            if blob == "?":
                unread.append(rel)
                break
            if blob is None:
                continue
            heads = proof._digests(blob)
            hit = {rid for rid, c in mine if proof._content_matches(c, heads)}
            if hit:   # a version an agent left exactly
                runs |= hit
                written |= _lines(blob)
        if not written:
            continue
        added = _added(cwd, parent, commit, rel)
        if added is None:
            unread.append(rel)
            continue
        n = sum(1 for ln in added if ln in written)
        if n:
            out[rel] = n
    return out, runs, unread


def changes_of(runs, top):
    """rel -> [(run_id, change)] of the opened workspace changes of verified `runs` ({run_id, records, opened,
    salts}), placed in the repository at `top`."""
    out = {}
    for run in runs:
        for c in proof._written(run, top)[0]:
            if c["rel"]:
                out.setdefault(c["rel"], []).append((run["run_id"], c))
    return out


def slug(cwd):
    """OWNER/NAME of `cwd`'s origin remote on GitHub, or None."""
    url = _git(cwd, "remote", "get-url", "origin")
    m = url and _REMOTE.match(url.decode().strip())
    return m and m.group("slug")


def gh_api(path):
    """Every page of GitHub's answer to `path`, flattened (gh api --paginate --slurp). RuntimeError when any page fails:
    a partial answer is no answer."""
    try:
        p = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github+json", "--paginate", "--slurp", path],
                           capture_output=True, text=True, check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"gh could not run: {e}") from None
    if p.returncode != 0:
        raise RuntimeError((p.stderr.strip().splitlines() or ["gh api failed"])[-1])
    try:
        pages = json.loads(p.stdout)
    except ValueError:
        raise RuntimeError("gh api answered something that is not JSON") from None
    if not isinstance(pages, list) or not all(isinstance(x, list) for x in pages):
        raise RuntimeError("gh api answered something that is not a list of pages")
    return [x for page in pages for x in page]


def _bot(user):
    login = user.get("login") or ""
    return user.get("type") == "Bot" or login.endswith("[bot]")


def review(pr, reviews):
    """(bucket, why, reviewers) of a merged pull request `pr` from its `reviews` (in GitHub's order, oldest first)."""
    author, head = (pr.get("user") or {}).get("login"), (pr.get("head") or {}).get("sha")
    if not (author and head):
        return "unknown", "the pull request names no author or head commit", []
    latest = {}   # a COMMENTED review leaves the reviewer's last verdict standing
    for r in reviews:
        u = r.get("user") or {}
        if u.get("login") and r.get("state") in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[u["login"]] = r
    people = {who: r for who, r in latest.items() if who != author and not _bot(r["user"])}
    ok = sorted(who for who, r in people.items() if r["state"] == "APPROVED" and r.get("commit_id") == head)
    if ok:
        return "reviewed", f"approved at the merged head {head[:7]}", ok
    earlier = {who: r for who, r in people.items() if r["state"] == "APPROVED"}
    if earlier:
        at = sorted({(r.get("commit_id") or "?")[:7] for r in earlier.values()})
        return ("not_reviewed", f"approved an earlier commit ({', '.join(at)}), not the merged head {head[:7]}: "
                "the lines after it were not reviewed", sorted(earlier))
    own = [who for who, r in latest.items() if r["state"] == "APPROVED"]
    if own:
        return ("not_reviewed", "approved only by its author" if own == [author] else
                "approved only by its author or a bot", sorted(own))
    return "not_reviewed", "merged with no approval", []


class GitHub:
    """Places a first-parent commit of `branch` by the pull request that merged it, read through `api(path)`."""

    def __init__(self, repo, branch, api=gh_api):
        self.repo, self.branch, self.api, self.prs = repo, branch, api, {}

    def place(self, sha):
        """{bucket, why, pr, reviewers} of the commit `sha`."""
        try:
            pulls = self.api(f"repos/{self.repo}/commits/{sha}/pulls")
            merged = [p for p in pulls if isinstance(p, dict) and p.get("merged_at")
                      and (p.get("base") or {}).get("ref") == self.branch]
            exact = [p for p in merged if p.get("merge_commit_sha") == sha]
            pick = exact if len(exact) == 1 else merged
            if not pick:
                return {"bucket": "not_reviewed", "why": f"pushed to {self.branch} directly, no pull request merged it",
                        "pr": None, "reviewers": []}
            if len(pick) > 1:
                return {"bucket": "unknown", "why": f"{len(pick)} pull requests could have merged it", "pr": None,
                        "reviewers": []}
            pr = pick[0]
            n = pr.get("number")
            if n not in self.prs:
                self.prs[n] = review(pr, self.api(f"repos/{self.repo}/pulls/{n}/reviews"))
        except RuntimeError as e:
            return {"bucket": "unknown", "why": f"GitHub could not be read in full: {e}", "pr": None, "reviewers": []}
        bucket, why, who = self.prs[n]
        return {"bucket": bucket, "why": why, "pr": n, "reviewers": who}


def measure(cwd, branch, since, until, runs, forge="github", api=gh_api):
    """The `merged` object of the report: the lines verified `runs` wrote that reached `branch` of the repository at
    `cwd` in [since, until), by bucket. ValueError when `cwd` is no repository or git can't read `branch`."""
    top = _git(cwd, "rev-parse", "--show-toplevel")
    if top is None:
        raise ValueError(f"{cwd} is not a git repository")
    top = top.decode().strip()
    changes = changes_of(runs, top)
    repo = slug(top) if forge == "github" else None
    place = GitHub(repo, branch, api).place if repo else None
    why_none = ("--forge none: no forge was read" if forge == "none" else
                "origin is not a GitHub repository, so no pull request could be read")
    rows, totals, unread = [], dict.fromkeys(BUCKETS, 0), []
    for sha, parent in first_parent(top, branch, since, until):
        files, hit, cant = agent_lines(top, parent, sha, changes)
        unread += [f"{sha[:7]} {f}" for f in cant]
        if not files:
            continue
        where = place(sha) if place else {"bucket": "unknown", "why": why_none, "pr": None, "reviewers": []}
        lines = sum(files.values())
        totals[where["bucket"]] += lines
        rows.append({"commit": sha, "lines": lines, "files": files, "runs": sorted(hit), **where})
    return {"branch": branch, "forge": forge if repo or forge == "none" else None, "repo": repo,
            "lines": totals, "changes": rows, "counts": {b: sum(r["bucket"] == b for r in rows) for b in BUCKETS},
            "unread": unread, "runs_opened": sum(bool(r["opened"]) for r in runs), "runs": len(runs)}


def text(m, content=False):
    """The report's Merged section: lines by bucket, then each change (`content`: who approved, and why)."""
    total = sum(m["lines"].values())
    out = ["", f"Merged agent lines ({m['branch']}): {total:,} line{'s' if total != 1 else ''} in "
               f"{len(m['changes'])} change{'s' if len(m['changes']) != 1 else ''}"]
    for b, word in zip(BUCKETS, ("reviewed", "not reviewed", "unknown")):
        n = m["counts"][b]
        out.append(f"  {word:<13}{m['lines'][b]:>7,}  ({n} change{'s' if n != 1 else ''})")
    out.append("  Unknown is never counted as reviewed.")
    for r in m["changes"]:
        pr = f"PR #{r['pr']}" if r["pr"] else "no PR"
        out.append(f"  {r['commit'][:7]}  {pr:<10} {r['bucket'].replace('_', ' '):<13}{r['lines']:>6,} line{'s' if r['lines'] != 1 else ''}")
        if content:
            out.append(f"      {r['why']}" + (f" ({', '.join(r['reviewers'])})" if r["reviewers"] else ""))
    if m["runs"] > m["runs_opened"]:
        k = m["runs"] - m["runs_opened"]
        out.append(f"  {k} verified run{'s' if k != 1 else ''} had no workspace record that opened: what "
                   f"{'they' if k != 1 else 'it'} wrote is not counted")
    if m["unread"]:
        out.append(f"  git could not read {len(m['unread'])} file version{'s' if len(m['unread']) != 1 else ''}: "
                   "their lines are not counted")
    return out
