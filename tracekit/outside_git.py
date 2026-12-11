"""Read-only readers for unsigned outside git records (step 1: git-ai notes under `refs/notes/ai`).

Every record read here is untrusted outside evidence:
- Read strictly locally from git with zero network fetches (`GIT_NO_LAZY_FETCH=1`, `-c safe.bareRepository=explicit`).
- Always labelled `imported, not signer-observed` with `verified: False`.
- Stored strictly in `outside_evidence`; never fed into signed runs, proof findings, JUnit XML, or CI gates.
- Bounded to the newest `MAX_COMMITS` commits and `MAX_NOTE_BYTES` per note blob (checked before reading).
- Every untrusted string (tool, model, session id) is allowlist-checked against a strict ASCII charset and length
  cap at parse time, else replaced with `(unreadable)` so Markdown, HTML, links, control characters and long
  inputs never pass through.
"""
from __future__ import annotations

import json
import os
import re
import subprocess

LABEL = "imported, not signer-observed"
UNREADABLE = "(unreadable)"
GIT_AI_REF = "refs/notes/ai"
GIT_AI_SCHEMA = "authorship/3.0.0"

MAX_NOTE_BYTES = 1024 * 1024  # 1 MiB cap checked before reading the blob
MAX_NOTE_LINES = 50_000
MAX_COMMITS = 200
MAX_SESSIONS_RECORDED = 64
MAX_SESSIONS_SHOWN = 6
MAX_RECORDS_SHOWN = 20
MAX_LINE_NUMBER = 10_000_000

_HEX_SHA = re.compile(r"[0-9a-fA-F]{7,40}", re.ASCII)
_SAFE_TOOL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}", re.ASCII)
# Allow common provider/version separators (`/`, `:`, `@`) while starting with ASCII alphanumeric
# so leading `@mentions` and URL schemes (`://`, `http:`, etc.) are rejected in `sanitize_model`.
_SAFE_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,63}", re.ASCII)
_BAD_MODEL_SCHEMES = ("http:", "https:", "ftp:", "file:", "javascript:", "data:", "mailto:")
# Git AI Standard v3.0.0 §1.2.3.1: `s_<14hex>`, 16-hex legacy keys, and 7-hex legacy keys.
_SAFE_SESSION = re.compile(r"(?:s_[0-9a-f]{14}|[0-9a-f]{16}|[0-9a-f]{7})", re.ASCII)
_SESSION_TRACE_KEY = re.compile(r"(s_[0-9a-f]{14})::t_[0-9a-f]{14}", re.ASCII)
_HUMAN_KEY = re.compile(r"h_[0-9a-f]{14}", re.ASCII)
_LEGACY_KEY = re.compile(r"(?:[0-9a-f]{16}|[0-9a-f]{7})", re.ASCII)
_POS_INT = re.compile(r"[1-9][0-9]{0,7}", re.ASCII)


def sanitize_tool(value) -> str:
    """Return `value` if it matches the strict ASCII tool allowlist, else `(unreadable)`."""
    return value if isinstance(value, str) and _SAFE_TOOL.fullmatch(value) else UNREADABLE


def sanitize_model(value) -> str:
    """Return `value` if it matches the strict ASCII model allowlist (excluding URLs/mentions), else `(unreadable)`."""
    if not (isinstance(value, str) and _SAFE_MODEL.fullmatch(value)):
        return UNREADABLE
    low = value.lower()
    if "://" in value or ".." in value or low.startswith(_BAD_MODEL_SCHEMES):
        return UNREADABLE
    return value


def sanitize_session_key(value) -> str:
    """Return `value` if it matches a git-ai v3 session id (`s_<14hex>`) or legacy hash (`<16hex>` / `<7hex>`)."""
    return value if isinstance(value, str) and _SAFE_SESSION.fullmatch(value) else UNREADABLE


def _unreadable(commit_sha: str, reason: str) -> dict:
    sha = commit_sha.lower()
    return {
        "format": "git-ai",
        "ref": GIT_AI_REF,
        "commit": sha,
        "short_commit": sha[:12],
        "verified": False,
        "label": LABEL,
        "status": "unreadable",
        "files_count": 0,
        "ai_lines": 0,
        "human_lines": 0,
        "sessions": [],
        "humans_count": 0,
        "reason": reason,
    }


def _parse_line_ranges(spec: str):
    """Parse git-ai 1-indexed line range spec (`42`, `19-222`, `1,2,19-222`) into `(start, end)` pairs, or None."""
    if not spec or " " in spec or "\t" in spec:
        return None
    out = []
    for part in spec.split(","):
        if not part:
            return None
        if "-" in part:
            lo_s, sep, hi_s = part.partition("-")
            if not sep or "-" in hi_s or not _POS_INT.fullmatch(lo_s) or not _POS_INT.fullmatch(hi_s):
                return None
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi < lo or hi > MAX_LINE_NUMBER:
                return None
            out.append((lo, hi))
        else:
            if not _POS_INT.fullmatch(part):
                return None
            n = int(part)
            if n < 1 or n > MAX_LINE_NUMBER:
                return None
            out.append((n, n))
    return out


def _merged_line_count(intervals: list) -> int:
    """Total unique lines covered by inclusive `(start, end)` intervals in O(k log k) memory/time."""
    if not intervals:
        return 0
    ordered = sorted(intervals)
    cur_lo, cur_hi = ordered[0]
    total = 0
    for lo, hi in ordered[1:]:
        if lo <= cur_hi + 1:
            if hi > cur_hi:
                cur_hi = hi
        else:
            total += cur_hi - cur_lo + 1
            cur_lo, cur_hi = lo, hi
    return total + (cur_hi - cur_lo + 1)


def _extract_agent_id(entry) -> tuple[str, str]:
    """Extract allowlist-checked `(tool, model)` from a git-ai session or legacy prompt metadata object."""
    if not isinstance(entry, dict):
        return UNREADABLE, UNREADABLE
    agent = entry.get("agent_id")
    if not isinstance(agent, dict):
        return UNREADABLE, UNREADABLE
    return sanitize_tool(agent.get("tool")), sanitize_model(agent.get("model"))


def parse_git_ai_note(raw_bytes: bytes, commit_sha: str) -> dict:
    """Parse a Git AI Standard v3.0.0 (`authorship/3.0.0`) note payload into an unsigned outside_evidence dict."""
    if len(raw_bytes) > MAX_NOTE_BYTES:
        return _unreadable(commit_sha, "note exceeds 1 MiB limit")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return _unreadable(commit_sha, "note is not valid UTF-8")

    lines = [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]
    if len(lines) > MAX_NOTE_LINES:
        return _unreadable(commit_sha, "note exceeds line limit")

    divider = None
    for idx, line in enumerate(lines):
        if line == "---":
            divider = idx
            break
    if divider is None:
        return _unreadable(commit_sha, "missing --- divider")

    att_lines = lines[:divider]
    meta_text = "\n".join(lines[divider + 1:]).strip()
    if not meta_text:
        return _unreadable(commit_sha, "missing metadata section")
    try:
        meta = json.loads(meta_text)
    except (ValueError, RecursionError):
        return _unreadable(commit_sha, "metadata is not valid JSON")
    if not isinstance(meta, dict):
        return _unreadable(commit_sha, "metadata is not a JSON object")
    if meta.get("schema_version") != GIT_AI_SCHEMA:
        return _unreadable(commit_sha, "unsupported schema_version")

    raw_sessions = meta.get("sessions")
    raw_prompts = meta.get("prompts")
    raw_humans = meta.get("humans")
    if raw_sessions is not None and not isinstance(raw_sessions, dict):
        return _unreadable(commit_sha, "invalid sessions metadata")
    if raw_prompts is not None and not isinstance(raw_prompts, dict):
        return _unreadable(commit_sha, "invalid prompts metadata")
    if raw_humans is not None and not isinstance(raw_humans, dict):
        return _unreadable(commit_sha, "invalid humans metadata")
    meta_sessions = raw_sessions or {}
    meta_prompts = raw_prompts or {}
    meta_humans = raw_humans or {}

    current_file = None
    files: set[str] = set()
    file_ai: dict[str, list] = {}
    file_human: dict[str, list] = {}
    session_files: dict[str, dict[str, list]] = {}
    seen_sessions: set[str] = set()
    seen_legacy: set[str] = set()
    seen_humans: set[str] = set()

    for line in att_lines:
        if not line:
            continue
        if line.startswith("  "):
            if current_file is None or line.startswith("   "):
                return _unreadable(commit_sha, "malformed attestation entry")
            body = line[2:]
            key, sep, range_spec = body.partition(" ")
            if not sep or not key or " " in range_spec:
                return _unreadable(commit_sha, "malformed attestation entry")
            ranges = _parse_line_ranges(range_spec)
            if ranges is None:
                return _unreadable(commit_sha, "malformed line range")
            m_sess = _SESSION_TRACE_KEY.fullmatch(key)
            if m_sess:
                sid = m_sess.group(1)
                seen_sessions.add(sid)
                file_ai.setdefault(current_file, []).extend(ranges)
                session_files.setdefault(sid, {}).setdefault(current_file, []).extend(ranges)
            elif _HUMAN_KEY.fullmatch(key):
                seen_humans.add(key)
                file_human.setdefault(current_file, []).extend(ranges)
            elif _LEGACY_KEY.fullmatch(key):
                seen_legacy.add(key)
                file_ai.setdefault(current_file, []).extend(ranges)
                session_files.setdefault(key, {}).setdefault(current_file, []).extend(ranges)
            else:
                return _unreadable(commit_sha, "invalid attestation key")
        elif line[0].isspace():
            return _unreadable(commit_sha, "malformed attestation indentation")
        else:
            path = line
            if path.startswith('"'):
                if len(path) < 2 or not path.endswith('"'):
                    return _unreadable(commit_sha, "malformed quoted file path")
                path = path[1:-1]
            if not path:
                return _unreadable(commit_sha, "empty file path")
            current_file = path
            files.add(path)

    ai_lines = sum(_merged_line_count(ivs) for ivs in file_ai.values())
    human_lines = sum(_merged_line_count(ivs) for ivs in file_human.values())

    session_rows = []
    for raw_key in sorted(seen_sessions | set(meta_sessions)):
        if len(session_rows) >= MAX_SESSIONS_RECORDED:
            break
        tool, model = _extract_agent_id(meta_sessions.get(raw_key))
        line_total = sum(_merged_line_count(ivs) for ivs in session_files.get(raw_key, {}).values())
        session_rows.append({
            "session_id": sanitize_session_key(raw_key),
            "tool": tool,
            "model": model,
            "lines": line_total,
            "legacy": False,
        })
    for raw_key in sorted(seen_legacy | set(meta_prompts)):
        if len(session_rows) >= MAX_SESSIONS_RECORDED:
            break
        tool, model = _extract_agent_id(meta_prompts.get(raw_key))
        line_total = sum(_merged_line_count(ivs) for ivs in session_files.get(raw_key, {}).values())
        session_rows.append({
            "session_id": sanitize_session_key(raw_key),
            "tool": tool,
            "model": model,
            "lines": line_total,
            "legacy": True,
        })

    humans_count = len(seen_humans | set(meta_humans))
    sha = commit_sha.lower()
    return {
        "format": "git-ai",
        "ref": GIT_AI_REF,
        "commit": sha,
        "short_commit": sha[:12],
        "verified": False,
        "label": LABEL,
        "status": "parsed",
        "files_count": len(files),
        "ai_lines": ai_lines,
        "human_lines": human_lines,
        "sessions": session_rows,
        "humans_count": humans_count,
    }


def _git_bytes(args: list[str], cwd=None, stdin=None, timeout: int = 30):
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    return subprocess.run(
        ["git", "-c", "safe.bareRepository=explicit", *args],
        cwd=cwd, input=stdin, env=env, capture_output=True, check=False, timeout=timeout,
    )


def _lookup_note_oid(note_map: dict[str, str], sha: str) -> str | None:
    if sha in note_map:
        return note_map[sha]
    if len(sha) < 40:
        matches = [oid for commit, oid in note_map.items() if commit.startswith(sha)]
        if len(matches) == 1:
            return matches[0]
    return None


def _batch_check_objects(oids: list[str], cwd=None) -> dict[str, tuple[str, int]]:
    """Inspect `(object_type, size)` for each oid in one local `git cat-file --batch-check` call."""
    if not oids:
        return {}
    stdin = ("\n".join(oids) + "\n").encode("ascii")
    proc = _git_bytes(["cat-file", "--batch-check=%(objecttype) %(objectsize)"], cwd=cwd, stdin=stdin)
    out = proc.stdout.decode("utf-8", "replace").splitlines()
    if len(out) != len(oids):
        return {}
    info = {}
    for oid, line in zip(oids, out):
        parts = line.split()
        if len(parts) == 2 and parts[1] == "missing":
            info[oid] = ("missing", -1)
        elif len(parts) == 2 and parts[1].isdigit():
            info[oid] = (parts[0], int(parts[1]))
        else:
            info[oid] = ("unknown", -1)
    return info


def read_commits_capped(shas, cwd=None, limit: int | None = None) -> tuple[list[dict], int]:
    """Read local `refs/notes/ai` records for up to the newest `limit` commits in `shas`.

    Returns `(records, omitted_commits)`. Returns `([], 0)` when git is unavailable, `cwd` is not
    a git repository, or `refs/notes/ai` is absent. Never fetches over the network.
    """
    cap = MAX_COMMITS if limit is None else limit
    valid = [s.lower() for s in dict.fromkeys(shas or ()) if isinstance(s, str) and _HEX_SHA.fullmatch(s)]
    if not valid:
        return [], 0
    try:
        ref_chk = _git_bytes(["rev-parse", "--verify", "--quiet", GIT_AI_REF], cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return [], 0
    if ref_chk.returncode != 0:
        return [], 0

    omitted = max(0, len(valid) - cap) if cap > 0 else len(valid)
    kept = valid[-cap:] if (cap > 0 and omitted) else (valid if cap > 0 else [])
    if not kept:
        return [], omitted

    try:
        listed = _git_bytes(["notes", f"--ref={GIT_AI_REF}", "list"], cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        return [], omitted
    if listed.returncode != 0:
        return [], omitted

    note_map: dict[str, str] = {}
    for line in listed.stdout.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and _HEX_SHA.fullmatch(parts[0]) and _HEX_SHA.fullmatch(parts[1]):
            note_map[parts[1].lower()] = parts[0].lower()

    matched: list[tuple[str, str]] = []
    for sha in kept:
        oid = _lookup_note_oid(note_map, sha)
        if oid is not None:
            matched.append((sha, oid))
    if not matched:
        return [], omitted

    unique_oids = list(dict.fromkeys(oid for _, oid in matched))
    try:
        obj_info = _batch_check_objects(unique_oids, cwd=cwd)
    except (OSError, subprocess.TimeoutExpired):
        obj_info = {}

    records = []
    for sha, blob_oid in matched:
        meta = obj_info.get(blob_oid)
        if meta is None:
            records.append(_unreadable(sha, "note object is not in this clone"))
            continue
        obj_type, size = meta
        if obj_type == "missing":
            records.append(_unreadable(sha, "note object is not in this clone"))
            continue
        if obj_type != "blob":
            records.append(_unreadable(sha, "note object is not a blob"))
            continue
        if size < 0:
            records.append(_unreadable(sha, "cannot inspect note object"))
            continue
        if size > MAX_NOTE_BYTES:
            records.append(_unreadable(sha, "note exceeds 1 MiB limit"))
            continue
        try:
            blob = _git_bytes(["cat-file", "blob", blob_oid], cwd=cwd)
        except (OSError, subprocess.TimeoutExpired):
            records.append(_unreadable(sha, "note object is not in this clone"))
            continue
        if blob.returncode != 0:
            records.append(_unreadable(sha, "note object is not in this clone"))
            continue
        records.append(parse_git_ai_note(blob.stdout, sha))
    return records, omitted


def read_commits(shas, cwd=None, limit: int | None = None) -> list[dict]:
    """Read local `refs/notes/ai` records for up to the newest `limit` commits in `shas`."""
    return read_commits_capped(shas, cwd=cwd, limit=limit)[0]


def read_repo_window_capped(repo_dir: str, since_ts: float, until_ts: float,
                            limit: int | None = None) -> tuple[list[dict], int]:
    """Read local `refs/notes/ai` records for commits in `[since_ts, until_ts)` in `repo_dir`."""
    if not repo_dir or not os.path.isdir(repo_dir):
        raise ValueError(f"--repo {repo_dir!r} does not exist or is not a directory")
    try:
        chk = _git_bytes(["rev-parse", "--git-dir"], cwd=repo_dir)
    except FileNotFoundError:
        raise ValueError("git not found; --repo requires git") from None
    except subprocess.TimeoutExpired:
        raise ValueError(f"--repo {repo_dir!r}: git timed out") from None
    if chk.returncode != 0:
        raise ValueError(f"--repo {repo_dir!r} is not a git repository")

    try:
        ref_chk = _git_bytes(["rev-parse", "--verify", "--quiet", GIT_AI_REF], cwd=repo_dir)
    except (OSError, subprocess.TimeoutExpired):
        return [], 0
    if ref_chk.returncode != 0:
        return [], 0

    try:
        # Filter the exact half-open [since_ts, until_ts) window locally to match `tracekit report`.
        proc = _git_bytes([
            "rev-list", "--reverse",
            f"--since={max(0, int(since_ts) - 1)}", f"--until={int(until_ts)}",
            "--format=%H %ct", "HEAD", "--",
        ], cwd=repo_dir)
    except (OSError, subprocess.TimeoutExpired):
        return [], 0
    if proc.returncode != 0:
        return [], 0

    shas = []
    for line in proc.stdout.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and _HEX_SHA.fullmatch(parts[0]) and parts[1].isdigit():
            ct = int(parts[1])
            if since_ts <= ct < until_ts:
                shas.append(parts[0])
    return read_commits_capped(shas, cwd=repo_dir, limit=limit)


def read_repo_window(repo_dir: str, since_ts: float, until_ts: float, limit: int | None = None) -> list[dict]:
    """Read local `refs/notes/ai` records for commits in `[since_ts, until_ts)` in `repo_dir`."""
    return read_repo_window_capped(repo_dir, since_ts, until_ts, limit=limit)[0]


def _fmt_tok(value: str, markdown: bool) -> str:
    """Format an already-sanitized token: backtick-wrapped in Markdown unless it is `(unreadable)`."""
    if value == UNREADABLE:
        return UNREADABLE
    return f"`{value}`" if markdown else value


def _format_sessions(sessions: list[dict], markdown: bool) -> str:
    if not sessions:
        return ""
    parts = []
    for s in sessions[:MAX_SESSIONS_SHOWN]:
        tool = sanitize_tool(s.get("tool"))
        model = sanitize_model(s.get("model"))
        sid = sanitize_session_key(s.get("session_id"))
        parts.append(f"{_fmt_tok(tool, markdown)} / {_fmt_tok(model, markdown)}, session {_fmt_tok(sid, markdown)}")
    if len(sessions) > MAX_SESSIONS_SHOWN:
        parts.append(f"+{len(sessions) - MAX_SESSIONS_SHOWN} more")
    return " (" + "; ".join(parts) + ")"


def format_entry(rec: dict, markdown: bool = False) -> str:
    """Format one outside_evidence dict using fixed labels, counts, and allowlist-checked strings only."""
    short = str(rec.get("short_commit") or "")
    if not _HEX_SHA.fullmatch(short):
        short = UNREADABLE
    fmt = "git-ai"
    ref = GIT_AI_REF
    head = (f"`{fmt}` (`{ref}`, commit {_fmt_tok(short, True)})"
            if markdown else f"{fmt} ({ref}, commit {short})")
    if rec.get("status") != "parsed":
        reason = rec.get("reason")
        if not isinstance(reason, str) or not re.fullmatch(r"[A-Za-z0-9 _.-]{1,64}", reason, re.ASCII):
            reason = "invalid note"
        return f"{head} — {LABEL}: {UNREADABLE} ({reason})"

    files_n = int(rec.get("files_count") or 0)
    ai_n = int(rec.get("ai_lines") or 0)
    human_n = int(rec.get("human_lines") or 0)
    counts = [
        f"{files_n} file{'s' * (files_n != 1)}",
        f"{ai_n} AI-attributed line{'s' * (ai_n != 1)}",
    ]
    if human_n:
        counts.append(f"{human_n} human-attributed line{'s' * (human_n != 1)}")
    sess_text = _format_sessions(rec.get("sessions") or [], markdown=markdown)
    return f"{head} — {LABEL}: {', '.join(counts)}{sess_text}"


def _omitted_commits_note(omitted_commits: int) -> str:
    return (f"+{omitted_commits} earlier commit{'s' * (omitted_commits != 1)} not checked for outside git records "
            f"(limit: {MAX_COMMITS} commits)")


def _more_records_note(hidden: int) -> str:
    return f"+{hidden} more outside git record{'s' * (hidden != 1)} not shown"


def markdown_block(records, max_chars: int | None = None, omitted_commits: int = 0) -> str:
    """Render the separate unsigned outside-records Markdown section for `tracekit proof`, or `""` when empty.

    When `max_chars` is set, fits strictly within `max_chars` (truncating outside records first so signed
    evidence is never displaced; returns `""` if even the heading and summary cannot fit).
    """
    recs = list(records or ())
    omitted_commits = max(0, int(omitted_commits or 0))
    if not recs and not omitted_commits:
        return ""
    header = f"**Outside git records** ({LABEL} — never verified, never graded)"
    bullets = [f"- {format_entry(rec, markdown=True)}" for rec in recs[:MAX_RECORDS_SHOWN]]
    cap_line = f"- {_omitted_commits_note(omitted_commits)}" if omitted_commits else None

    def _assemble(n_shown: int, include_cap: bool = True) -> str:
        lines = [header, *bullets[:n_shown]]
        hidden = len(recs) - n_shown
        if hidden > 0:
            lines.append(f"- {_more_records_note(hidden)}")
        if include_cap and cap_line:
            lines.append(cap_line)
        return "\n".join(lines)

    if max_chars is None:
        return _assemble(len(bullets))
    if max_chars <= 0:
        return ""
    for n in range(len(bullets), -1, -1):
        cand = _assemble(n, include_cap=True)
        if len(cand) <= max_chars:
            return cand
    if cap_line and not recs:
        cand = "\n".join((header, cap_line))
        return cand if len(cand) <= max_chars else ""
    cand = _assemble(0, include_cap=False)
    return cand if len(cand) <= max_chars else ""


def report_lines(records, omitted_commits: int = 0) -> list[str]:
    """Render the separate unsigned outside-records block for `tracekit report`, or `[]` when empty."""
    recs = list(records or ())
    omitted_commits = max(0, int(omitted_commits or 0))
    if not recs and not omitted_commits:
        return []
    lines = [f"Outside git records ({LABEL} — never verified):"]
    for rec in recs[:MAX_RECORDS_SHOWN]:
        lines.append(f"  {format_entry(rec, markdown=False)}")
    if len(recs) > MAX_RECORDS_SHOWN:
        lines.append(f"  {_more_records_note(len(recs) - MAX_RECORDS_SHOWN)}")
    if omitted_commits:
        lines.append(f"  {_omitted_commits_note(omitted_commits)}")
    return lines
