#!/usr/bin/env python3
"""Upsert a single bot-owned Tracekit CI verification comment on a pull request.

Run under ``python -I`` from ``action.yml`` after ``Verify bundle`` completes.
Uses ``gh api`` (preinstalled on GitHub runners) with no third-party dependencies.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from typing import Any, Mapping, Sequence

MARKER = "<!-- tracekit-proof-ci -->"
PROOF_MARKER = "<!-- tracekit-proof -->"
BOT_AUTHOR = "github-actions[bot]"
AUTHOR_SUMMARY_NOTE = "an author-side summary, not evidence"
# the proof's own lead line, which shows the note as text; the note anywhere else (an HTML comment) may show nothing
AUTHOR_LEAD = re.compile(r"\*\*Tracekit run proof(?: \(\d+ runs\))?\*\* \(" + re.escape(AUTHOR_SUMMARY_NOTE) + r"\)")

MAX_REASON_LINES = 5
MAX_REASON_LINE_CHARS = 240
MAX_SUMMARY_BYTES = 262_144
MAX_SUMMARY_CHARS = 55_000
MAX_CARD_CHARS = 65_000   # under GitHub's 65,536-character comment limit, with room for our marker

_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_PR_RE = re.compile(r"^[1-9][0-9]*$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_BACKTICK_RUN_RE = re.compile(r"`+")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def short_sha(sha: str) -> str:
    """Return a validated 7-character lowercase short commit SHA, or empty string."""
    cleaned = sha.strip()
    if _SHA_RE.fullmatch(cleaned):
        return cleaned[:7].lower()
    return ""


def code_span(text: str) -> str:
    """Render *text* safely as a CommonMark inline code span."""
    cleaned = _CTRL_RE.sub(" ", text).strip()
    runs = [len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(cleaned)]
    ticks = "`" * ((max(runs) + 1) if runs else 1)
    if not cleaned:
        return f"{ticks} {ticks}"
    if cleaned.startswith("`") or cleaned.endswith("`"):
        return f"{ticks} {cleaned} {ticks}"
    return f"{ticks}{cleaned}{ticks}"


def fenced_block(text: str, info: str = "text") -> str:
    """Wrap *text* in a backtick fence strictly longer than any backtick run inside it."""
    runs = [len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(text)]
    fence = "`" * max(3, (max(runs) + 1) if runs else 3)
    return f"{fence}{info}\n{text}\n{fence}"


def trim_reason(
    lines: Sequence[str],
    *,
    max_lines: int = MAX_REASON_LINES,
    max_line_chars: int = MAX_REASON_LINE_CHARS,
) -> str:
    """Normalize, deduplicate, and bound untrusted verification failure lines."""
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in lines:
        for part in str(raw).replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            line = _CTRL_RE.sub(" ", part).strip()
            if line.startswith("::error::"):
                line = line[len("::error::"):].strip()
            if not line or line in seen:
                continue
            seen.add(line)
            if len(line) > max_line_chars:
                line = line[: max_line_chars - 1].rstrip() + "…"
            normalized.append(line)
    if len(normalized) <= max_lines:
        return "\n".join(normalized)
    extra = len(normalized) - max_lines
    suffix = "line" if extra == 1 else "lines"
    return "\n".join(normalized[:max_lines] + [f"... (+{extra} more {suffix})"])


def extract_failure_reason(
    report: Mapping[str, Any] | None,
    err_text: str,
    exit_code: int,
) -> str:
    """Collect a bounded, readable failure reason from the verifier report and stderr."""
    lines: list[str] = []
    if isinstance(report, Mapping):
        failed_checks: set[str] = set()
        checks = report.get("checks")
        if isinstance(checks, list):
            for check in checks:
                if isinstance(check, Mapping) and check.get("status") == "fail":
                    name = str(check.get("check") or "check")
                    failed_checks.add(name)
                    detail = str(check.get("detail") or "failed")
                    lines.append(f"{name}: {detail}")
                    problems = check.get("problems")
                    if isinstance(problems, list):
                        lines.extend(str(p) for p in problems if p)
        failures = report.get("failures")
        if isinstance(failures, list):
            for item in failures:
                text = str(item)
                if text and text not in failed_checks:
                    lines.append(text)
        if not lines and exit_code == 3:
            warnings = report.get("warnings")
            if isinstance(warnings, list):
                lines.extend(f"warning (--strict): {item}" for item in warnings if item)
    if err_text.strip():
        lines.append(err_text)
    reason = trim_reason(lines)
    return reason or f"Verification exited with code {exit_code}."


def read_safe_summary(summary_path: str, workspace: str) -> str:
    """Read an author-reviewed summary inside *workspace*, refusing traversal and symlinks."""
    raw = summary_path.strip()
    if not raw:
        return ""
    if ".." in raw.replace(os.sep, "/").split("/"):
        raise ValueError(f"summary {summary_path}: give the path without `..` components")
    given = os.path.abspath(raw)
    if workspace:
        inside = lambda p, w: p == w or p.startswith(w + os.sep)
        ws_abs, ws_real = os.path.abspath(workspace), os.path.realpath(workspace)
        root = next((w for w in (ws_abs, ws_real) if inside(given, w)), "")
        if not root:
            raise ValueError(f"summary {summary_path}: must stay inside $GITHUB_WORKSPACE")
        p = given
        while p != root:
            if os.path.islink(p):
                rel = os.path.relpath(p, root)
                raise ValueError(f"summary {summary_path}: {rel} in $GITHUB_WORKSPACE is a symlink")
            p = os.path.dirname(p)
        if not inside(os.path.realpath(given), ws_real):
            raise ValueError(f"summary {summary_path}: escapes $GITHUB_WORKSPACE")
    if not os.path.lexists(given):
        raise ValueError(f"summary {summary_path}: file not found")
    try:
        st = os.lstat(given)
    except OSError as exc:
        raise ValueError(f"summary {summary_path}: could not inspect file ({exc.strerror or exc})") from None
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"summary {summary_path}: must be a regular file (not a symlink or directory)")
    try:
        with open(given, "rb") as f:
            data = f.read(MAX_SUMMARY_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"summary {summary_path}: could not read file ({exc.strerror or exc})") from None
    truncated = len(data) > MAX_SUMMARY_BYTES
    text = data[:MAX_SUMMARY_BYTES].decode("utf-8-sig", errors="replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    # Strip leading blank lines and any tracekit HTML comment markers so the proof's own
    # "an author-side summary, not evidence" line stays at the top of the posted summary.
    lines = text.split("\n")
    while lines and lines[0].strip() in ("", PROOF_MARKER, MARKER):
        lines.pop(0)
    body = "\n".join(lines).strip()
    if not body:
        return ""

    first_line = body.split("\n", 1)[0]
    if not AUTHOR_LEAD.match(first_line):
        body = f"**Tracekit run proof** ({AUTHOR_SUMMARY_NOTE})\n\n{body}"

    if len(body) > MAX_SUMMARY_CHARS:
        body = body[:MAX_SUMMARY_CHARS].rstrip()
        truncated = True
    if truncated:
        body = f"{body}\n\n_(Summary truncated to fit GitHub's comment size limit.)_"
    return body


def _offline_verify_command(bundle: str, trust: str, key: str, witness: str) -> str:
    bundle_name = os.path.basename(bundle.replace("\\", "/")) or bundle
    parts = ["tracekit", "verify", bundle_name]
    if trust:
        parts.extend(["--trust", trust])
    elif key:
        parts.extend(["--key", key])
    elif witness:
        parts.extend(["--witness", witness])
    return " ".join(parts)


def render_comment(
    *,
    verified: bool,
    exit_code: int,
    bundle: str,
    head_sha: str = "",
    trust: str = "",
    key: str = "",
    witness: str = "",
    artifact_name: str = "",
    report: Mapping[str, Any] | None = None,
    err_text: str = "",
    summary_text: str = "",
) -> str:
    """Render the complete Markdown body for the CI-owned PR comment."""
    bundle_label = code_span(bundle or "bundle.tkb")
    commit = short_sha(head_sha)
    at_commit = f" at {code_span(commit)}" if commit else ""
    if not verified or exit_code != 0:
        reason = extract_failure_reason(report, err_text, exit_code)
        header = (
            f"**Tracekit CI verification: FAILED**{at_commit} — {bundle_label} failed verification "
            f"(exit {code_span(str(exit_code))}). Author summary withheld until the bundle verifies."
        )
        return f"{MARKER}\n{header}\n\n{fenced_block(reason, 'text')}\n"

    if trust:
        target = f"verified against base-branch {code_span(trust)}"
    elif key:
        target = f"verified against {code_span(key)}"
    elif witness:
        target = f"verified against witness {code_span(witness)}"
    else:
        target = "verified"

    assurance = ""
    if isinstance(report, Mapping):
        raw_assurance = report.get("assurance")
        if isinstance(raw_assurance, str) and raw_assurance.strip():
            assurance = f" ({code_span(raw_assurance)})"

    verify_cmd = _offline_verify_command(bundle, trust, key, witness)
    if artifact_name.strip():
        artifact_note = (
            f" Download artifact {code_span(artifact_name)} to verify offline with "
            f"{code_span(verify_cmd)}."
        )
    else:
        artifact_note = f" Verify offline with {code_span(verify_cmd)}."

    header = f"**Tracekit CI verification: VERIFIED**{at_commit} — {bundle_label} {target}{assurance}.{artifact_note}"
    if summary_text.strip():
        return f"{MARKER}\n{header}\n\n---\n\n{summary_text.strip()}\n"
    return f"{MARKER}\n{header}\n"


def render_proof_comment(card: str) -> str:
    """The comment for a card `tracekit proof --packet` printed: its own markers off, ours on top, bounded."""
    lines = card.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and lines[0].strip() in ("", PROOF_MARKER, MARKER):
        lines.pop(0)
    body = "\n".join(lines).strip()
    if len(body) > MAX_CARD_CHARS:
        body = f"{body[:MAX_CARD_CHARS].rstrip()}\n\n_(Card truncated to fit GitHub's comment size limit.)_"
    return f"{MARKER}\n{body}\n"


def _iter_comments(payload: Any) -> list[Mapping[str, Any]]:
    """Flatten ``gh api --paginate --slurp`` pages or a plain comment list."""
    out: list[Mapping[str, Any]] = []
    if not isinstance(payload, list):
        return out
    for item in payload:
        if isinstance(item, list):
            for nested in item:
                if isinstance(nested, Mapping):
                    out.append(nested)
        elif isinstance(item, Mapping):
            out.append(item)
    return out


def find_bot_comment_id(payload: Any) -> int | None:
    """Return the id of an existing ``github-actions[bot]`` comment whose first line is *MARKER*."""
    for comment in _iter_comments(payload):
        cid = comment.get("id")
        if isinstance(cid, bool) or not isinstance(cid, int):
            continue
        user = comment.get("user")
        login = user.get("login") if isinstance(user, Mapping) else ""
        if login != BOT_AUTHOR:
            continue
        body = comment.get("body")
        if not isinstance(body, str):
            continue
        first_line = body.lstrip("\ufeff").split("\n", 1)[0].strip()
        if first_line == MARKER:
            return cid
    return None


def _is_readonly_forbidden(output: str) -> bool:
    low = output.lower()
    return (
        "http 403" in low
        or "403 forbidden" in low
        or "resource not accessible by integration" in low
    )


class ReadOnlyTokenError(RuntimeError):
    """Raised when ``gh api`` rejects comment access with HTTP 403 (e.g. fork PR token)."""


def upsert_comment(
    repo: str,
    pr_number: str,
    body: str,
    *,
    gh_bin: str = "gh",
    env: Mapping[str, str] | None = None,
) -> tuple[str, int | None]:
    """Create or update the single bot-owned comment via ``gh api``."""
    if not _REPO_RE.fullmatch(repo):
        raise ValueError(f"invalid repository name: {repo!r}")
    if not _PR_RE.fullmatch(pr_number):
        raise ValueError(f"invalid pull request number: {pr_number!r}")

    run_env = dict(os.environ if env is None else env)
    if not run_env.get("GH_TOKEN", "").strip():
        raise ValueError("github-token (GH_TOKEN) is required when comment is true")

    def run_gh(args: Sequence[str], *, stdin_data: str | None = None) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [gh_bin, *args],
            input=stdin_data,
            capture_output=True,
            text=True,
            env=run_env,
        )
        if proc.returncode != 0:
            combined = f"{proc.stderr}\n{proc.stdout}".strip()
            if _is_readonly_forbidden(combined):
                raise ReadOnlyTokenError(combined)
            raise RuntimeError(f"gh {' '.join(args)} failed (exit {proc.returncode}): {combined}")
        return proc

    listing = run_gh(
        [
            "api",
            "--paginate",
            "--slurp",
            f"repos/{repo}/issues/{pr_number}/comments?per_page=100",
        ]
    )
    existing = json.loads(listing.stdout) if listing.stdout.strip() else []
    comment_id = find_bot_comment_id(existing)
    payload = json.dumps({"body": body})

    if comment_id is not None:
        resp = run_gh(
            [
                "api",
                "--method",
                "PATCH",
                f"repos/{repo}/issues/comments/{comment_id}",
                "--input",
                "-",
            ],
            stdin_data=payload,
        )
        action = "updated"
    else:
        resp = run_gh(
            [
                "api",
                "--method",
                "POST",
                f"repos/{repo}/issues/{pr_number}/comments",
                "--input",
                "-",
            ],
            stdin_data=payload,
        )
        action = "created"

    returned_id = comment_id
    if resp.stdout.strip():
        try:
            parsed = json.loads(resp.stdout)
            if isinstance(parsed, Mapping) and isinstance(parsed.get("id"), int) and not isinstance(parsed.get("id"), bool):
                returned_id = parsed["id"]
        except json.JSONDecodeError:
            pass
    return action, returned_id


def _load_report(path: str) -> Mapping[str, Any] | None:
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            parsed = json.load(f)
        return parsed if isinstance(parsed, Mapping) else None
    except (OSError, json.JSONDecodeError):
        return None


def _read_text(path: str) -> str:
    if not path or not os.path.isfile(path):
        return ""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _read_exit_code(path: str, outcome: str) -> int:
    text = _read_text(path).strip()
    if text:
        try:
            return int(text)
        except ValueError:
            pass
    return 0 if outcome == "success" else 1


def main(environ: Mapping[str, str] | None = None) -> int:
    env = os.environ if environ is None else environ
    runner_temp = env.get("RUNNER_TEMP", "")
    outcome = env.get("TK_VERIFY_OUTCOME", "").strip().lower()
    report_path = os.path.join(runner_temp, "tracekit-verify.json") if runner_temp else ""
    err_path = os.path.join(runner_temp, "tracekit-verify.err") if runner_temp else ""
    code_path = os.path.join(runner_temp, "tracekit-verify.code") if runner_temp else ""

    report = _load_report(report_path)
    err_text = _read_text(err_path)
    exit_code = _read_exit_code(code_path, outcome)
    verified = (outcome == "success") and (exit_code == 0)

    summary_text = ""
    summary_path = env.get("TK_SUMMARY", "").strip()
    if verified and summary_path:
        try:
            summary_text = read_safe_summary(summary_path, env.get("GITHUB_WORKSPACE", ""))
        except ValueError as exc:
            print(f"::error::{exc}")
            return 1

    packet = env.get("TK_PROOF_PACKET", "").strip()
    card = _read_text(os.path.join(runner_temp, "tracekit-proof.md")) if packet and runner_temp else ""
    if card.strip():
        body = render_proof_comment(card)   # the card CI recomputed: posted whatever its verdict
    else:
        body = render_comment(
            verified=verified and not packet,
            exit_code=exit_code,
            bundle=packet or env.get("TK_BUNDLE", ""),
            head_sha=env.get("TK_HEAD_SHA", ""),
            trust=env.get("TK_TRUST", ""),
            key=env.get("TK_KEY", ""),
            witness=env.get("TK_WITNESS", ""),
            artifact_name=env.get("TK_ARTIFACT_NAME", ""),
            report=report,
            err_text=err_text,
            summary_text=summary_text,
        )

    repo = env.get("TK_REPO", "").strip()
    pr_number = env.get("TK_PR_NUMBER", "").strip()
    try:
        action, comment_id = upsert_comment(repo, pr_number, body, env=env)
    except ReadOnlyTokenError:
        print(
            "::notice::Tracekit CI could not post or update the pull request comment (HTTP 403): "
            "either this is a fork PR with a read-only GITHUB_TOKEN, or the workflow job is missing "
            "`permissions: { pull-requests: write }`. Keeping verification verdict as-is without pull_request_target."
        )
        return 0
    except (ValueError, RuntimeError) as exc:
        print(f"::error::{exc}")
        return 1

    print(f"Tracekit CI comment {action} (id={comment_id})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
